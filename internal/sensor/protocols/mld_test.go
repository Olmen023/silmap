package protocols

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// mldRA is a Hop-by-Hop header (next header ICMPv6) holding a Router Alert
// option with value 0 (MLD) and a PadN to fill the 8 bytes.
var mldRA = []byte{58, 0, 5, 2, 0, 0, 1, 0}

// mldFrame is a well-formed MLD frame: hop limit 1, the Router Alert header,
// then the ICMPv6 message, from src.
func mldFrame(tb testing.TB, src string, msg []byte) []byte {
	return mldFrameHop(tb, src, 1, msg)
}

func mldFrameHop(tb testing.TB, src string, hop uint8, msg []byte) []byte {
	return ndpPacket(tb, src, hop, layers.IPProtocolIPv6HopByHop, cat(mldRA, msg))
}

// mldV1 is a 24-byte v1 message: type, code, checksum, max response delay,
// reserved and the group.
func mldV1(typ byte, group string) []byte {
	return cat(icmp6(typ, 0), []byte{0, 0, 0, 0}, a16(group))
}

// mldQueryV2 is a v2 Query: the v1 layout, S/QRV, QQIC and the sources.
func mldQueryV2(group string, sources ...string) []byte {
	b := cat(mldV1(130, group), []byte{2, 125, byte(len(sources) >> 8), byte(len(sources))})
	for _, s := range sources {
		b = append(b, a16(s)...)
	}
	return b
}

// mldRecord is one multicast address record: type, aux data (4*words bytes of
// 0xaa), the group and the sources.
func mldRecord(rtype byte, group string, aux int, sources ...string) []byte {
	b := []byte{rtype, byte(aux), byte(len(sources) >> 8), byte(len(sources))}
	b = append(b, a16(group)...)
	for _, s := range sources {
		b = append(b, a16(s)...)
	}
	for i := 0; i < 4*aux; i++ {
		b = append(b, 0xaa)
	}
	return b
}

// mldV2Report is a v2 Report that declares n records and holds the given ones.
func mldV2Report(n int, records ...[]byte) []byte {
	b := cat(icmp6(143, 0), []byte{0, 0, byte(n >> 8), byte(n)})
	return cat(b, cat(records...))
}

func mldParse(data []byte) (*model.Event, bool) {
	return MLD{}.Parse(sensor.Frame{Iface: "eth0", Time: fuzzTime, Data: data})
}

func mustMLD(t *testing.T, data []byte) *model.Event {
	t.Helper()
	ev, ok := mldParse(data)
	if !ok {
		t.Fatal("frame rejected, want an event")
	}
	return ev
}

func rejectedMLD(t *testing.T, name string, data []byte) {
	t.Helper()
	if ev, ok := mldParse(data); ok || ev != nil {
		t.Errorf("%s: accepted (%+v), want rejected", name, ev)
	}
}

// mldSeeds returns valid frames: both queries, the v1 Report and Done, and v2
// Reports with solicited-node, well-known, source-carrying and aux-carrying
// records, plus one with a longer Hop-by-Hop header.
func mldSeeds(tb testing.TB) [][]byte {
	long := cat([]byte{58, 1, 1, 4, 0, 0, 0, 0, 5, 2, 0, 0, 1, 2, 0, 0}, mldV1(131, "ff02::fb"))
	return [][]byte{
		mldFrame(tb, "fe80::1", mldV1(130, "::")),
		mldFrame(tb, "fe80::1", mldQueryV2("::")),
		mldFrame(tb, "fe80::1", mldQueryV2("ff02::fb", "2001:db8::1", "fe80::5")),
		mldFrame(tb, "fe80::2", mldV1(131, "ff02::fb")),
		mldFrame(tb, "fe80::2", mldV1(132, "ff02::fb")),
		mldFrame(tb, "fe80::3", mldV2Report(4,
			mldRecord(4, "ff02::1:ff00:3", 0),
			mldRecord(2, "ff02::fb", 1, "2001:db8::9"),
			mldRecord(4, "ff02::1:3", 0),
			mldRecord(1, "ff02::c", 0, "fe80::7"))),
		ndpPacket(tb, "fe80::2", 1, layers.IPProtocolIPv6HopByHop, long),
	}
}

// TestMLDQuery: a query names the querier (a network device) and nothing
// else; the group asked about and the sources are never reported. v1 is
// exactly 24 bytes and v2 28 plus 16 per source.
func TestMLDQuery(t *testing.T) {
	for _, c := range []struct {
		name    string
		msg     []byte
		summary string
	}{
		{"v1 general", mldV1(130, "::"), "mldv1 query"},
		{"v1 group-specific", mldV1(130, "ff02::fb"), "mldv1 query"},
		{"v2 general", mldQueryV2("::"), "mldv2 query"},
		{"v2 group-specific with sources", mldQueryV2("ff02::1:3", "2001:db8::1", "2001:db8::2"), "mldv2 query"},
	} {
		t.Run(c.name, func(t *testing.T) {
			ev := mustMLD(t, mldFrame(t, "fe80::1", c.msg))
			want := &model.Event{Timestamp: fuzzTime, Protocol: model.ProtoMLD, Iface: "eth0", SrcIP: "fe80::1",
				SrcMAC: ndpEthSrc, Role: "network-device", Service: "mld-querier", Summary: c.summary}
			if !reflect.DeepEqual(ev, want) {
				t.Errorf("event = %+v\nwant    %+v", ev, want)
			}
		})
	}
}

// TestMLDQueryLengths: a length that is neither v1 nor a v2 query that holds
// its sources is dropped, and so is a group that is neither :: nor multicast.
func TestMLDQueryLengths(t *testing.T) {
	v2 := mldQueryV2("::", "2001:db8::1")
	for name, msg := range map[string][]byte{
		"25 bytes":                  append(mldV1(130, "::"), 0),
		"27 bytes":                  append(mldV1(130, "::"), 0, 0, 0),
		"v2 sources cut short":      v2[:len(v2)-1],
		"v2 declares 2, holds 1":    cat(mldQueryV2("::")[:26], []byte{0, 2}, a16("2001:db8::1")),
		"v2 declares 65535 sources": cat(mldQueryV2("::")[:26], []byte{0xff, 0xff}),
		"23 bytes":                  mldV1(130, "::")[:23],
		"group is a host address":   mldV1(130, "2001:db8::1"),
		"group is ::1":              mldV1(130, "::1"),
		"v2 group is a host":        mldQueryV2("fe80::5"),
	} {
		rejectedMLD(t, name, mldFrame(t, "fe80::1", msg))
	}
	// Trailing source bytes beyond the declared count are ignored.
	if _, ok := mldParse(mldFrame(t, "fe80::1", cat(mldQueryV2("::"), a16("2001:db8::1")))); !ok {
		t.Error("a v2 query with bytes after its sources was rejected")
	}
	// Ethernet padding after the frame is not part of the message: a v1 query
	// stays 24 bytes long.
	if ev, ok := mldParse(append(mldFrame(t, "fe80::1", mldV1(130, "::")), make([]byte, 10)...)); !ok || ev.Summary != "mldv1 query" {
		t.Errorf("padded v1 query = %+v, %v", ev, ok)
	}
}

// TestMLDReportV1: a Report reveals the host; only a well-known link-local
// group becomes a hint, and a solicited-node group, another scope or a
// transient group none.
func TestMLDReportV1(t *testing.T) {
	for group, want := range map[string]string{
		"ff02::fb":       "mld-joined-mdns",
		"ff02::1:3":      "mld-joined-llmnr",
		"ff02::c":        "mld-joined-ssdp",
		"ff02::1:2":      "mld-joined-dhcpv6-agents",
		"ff02::2":        "mld-joined-all-routers",
		"ff02::5":        "mld-joined-ospf-routers",
		"ff02::6":        "mld-joined-ospf-dr",
		"ff02::9":        "mld-joined-ripng-routers",
		"ff02::a":        "mld-joined-eigrp-routers",
		"ff02::d":        "mld-joined-pim-routers",
		"ff02::12":       "mld-joined-vrrp",
		"ff02::1:ff00:5": "", // solicited-node
		"ff05::fb":       "", // site scope
	} {
		ev := mustMLD(t, mldFrame(t, "fe80::2", mldV1(131, group)))
		w := &model.Event{Timestamp: fuzzTime, Protocol: model.ProtoMLD, Iface: "eth0", SrcIP: "fe80::2",
			SrcMAC: ndpEthSrc, Service: want, Summary: "mldv1 report"}
		if !reflect.DeepEqual(ev, w) {
			t.Errorf("report for %s = %+v\nwant %+v", group, ev, w)
		}
	}
	rejectedMLD(t, "group is a host address", mldFrame(t, "fe80::2", mldV1(131, "2001:db8::1")))
	rejectedMLD(t, "group is ::", mldFrame(t, "fe80::2", mldV1(131, "::")))
	rejectedMLD(t, "truncated group", mldFrame(t, "fe80::2", mldV1(131, "ff02::fb")[:23]))
}

// TestMLDDone: a Done reveals the host but is no join, so it gives no service.
func TestMLDDone(t *testing.T) {
	ev := mustMLD(t, mldFrame(t, "fe80::2", mldV1(132, "ff02::fb")))
	want := &model.Event{Timestamp: fuzzTime, Protocol: model.ProtoMLD, Iface: "eth0", SrcIP: "fe80::2",
		SrcMAC: ndpEthSrc, Summary: "mldv1 done"}
	if !reflect.DeepEqual(ev, want) {
		t.Errorf("done = %+v\nwant %+v", ev, want)
	}
	rejectedMLD(t, "group is a host address", mldFrame(t, "fe80::2", mldV1(132, "2001:db8::1")))
	rejectedMLD(t, "truncated", mldFrame(t, "fe80::2", mldV1(132, "ff02::fb")[:20]))
}

// TestMLDReportV2: the records are walked with their sources and aux data
// skipped; only EXCLUDE records (the way hosts join) give a hint, the hints
// are distinct and sorted, and no source address becomes anything.
func TestMLDReportV2(t *testing.T) {
	for _, c := range []struct {
		name string
		msg  []byte
		want string
	}{
		{"solicited-node only", mldV2Report(1, mldRecord(4, "ff02::1:ff00:3", 0)), ""},
		{"joins sorted", mldV2Report(3,
			mldRecord(4, "ff02::fb", 0), mldRecord(2, "ff02::1:3", 0), mldRecord(4, "ff02::c", 0)),
			"mld-joined-llmnr+mdns+ssdp"},
		{"duplicates merged", mldV2Report(3,
			mldRecord(4, "ff02::fb", 0), mldRecord(2, "ff02::fb", 0), mldRecord(4, "ff02::fb", 0)),
			"mld-joined-mdns"},
		{"include records are no join", mldV2Report(3,
			mldRecord(1, "ff02::fb", 0, "fe80::7"), mldRecord(3, "ff02::c", 0, "fe80::7"), mldRecord(5, "ff02::1:3", 0, "fe80::7")),
			""},
		{"block is no join", mldV2Report(1, mldRecord(6, "ff02::fb", 0, "fe80::7")), ""},
		{"aux data skipped", mldV2Report(2,
			mldRecord(4, "ff02::1:ff00:3", 3), mldRecord(4, "ff02::fb", 1, "2001:db8::1")), "mld-joined-mdns"},
		{"many sources skipped", mldV2Report(2,
			mldRecord(2, "ff02::fb", 0, manySources(80)...), mldRecord(4, "ff02::c", 0)), "mld-joined-mdns+ssdp"},
		{"other scopes ignored", mldV2Report(2, mldRecord(4, "ff05::fb", 0), mldRecord(4, "ff12::fb", 0)), ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			ev := mustMLD(t, mldFrame(t, "fe80::3", c.msg))
			want := &model.Event{Timestamp: fuzzTime, Protocol: model.ProtoMLD, Iface: "eth0", SrcIP: "fe80::3",
				SrcMAC: ndpEthSrc, Service: c.want, Summary: "mldv2 report"}
			if !reflect.DeepEqual(ev, want) {
				t.Errorf("event = %+v\nwant    %+v", ev, want)
			}
		})
	}
}

func manySources(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = "2001:db8::" + strings.Repeat("1", 1+i%3)
	}
	return out
}

// TestMLDReportV2Invalid: a malformed record makes the whole message invalid.
func TestMLDReportV2Invalid(t *testing.T) {
	good := mldRecord(4, "ff02::fb", 0)
	withSrc := mldRecord(4, "ff02::fb", 1, "2001:db8::1", "2001:db8::2")
	withSrcAndAux := mldRecord(4, "ff02::fb", 2, "2001:db8::1")
	for name, msg := range map[string][]byte{
		"no records":                      mldV2Report(0),
		"7 bytes":                         mldV2Report(0)[:7],
		"declares 2 records, holds 1":     mldV2Report(2, good),
		"declares 1, header truncated":    mldV2Report(1, good[:19]),
		"second record truncated":         mldV2Report(2, good, good[:10]),
		"sources cut short":               mldV2Report(1, withSrc[:len(withSrc)-20]),
		"aux data cut short":              mldV2Report(1, withSrcAndAux[:len(withSrcAndAux)-1]),
		"aux data missing on the last":    mldV2Report(1, withSrc[:20+32]),
		"declares many sources":           mldV2Report(1, cat([]byte{4, 0, 0xff, 0xff}, a16("ff02::fb"))),
		"unknown type, sources cut short": mldV2Report(1, mldRecord(7, "ff02::fb", 0, "2001:db8::1")[:30]),
		"unknown type, aux cut short":     mldV2Report(1, mldRecord(0, "ff02::fb", 2)[:25]),
		"group is a host":                 mldV2Report(1, mldRecord(4, "2001:db8::1", 0)),
		"group is ::":                     mldV2Report(1, mldRecord(4, "::", 0)),
		"a good record then a bad group":  mldV2Report(2, good, mldRecord(4, "fe80::1", 0)),
	} {
		rejectedMLD(t, name, mldFrame(t, "fe80::3", msg))
	}
}

// TestMLDReportV2UnknownRecordType: a record of a type outside 1..6 is skipped
// (RFC 3810 section 5.2.12), whatever its group, sources and aux data, and the
// records around it are still read.
func TestMLDReportV2UnknownRecordType(t *testing.T) {
	for _, rtype := range []byte{0, 7} { // both edges of the known range
		ev := mustMLD(t, mldFrame(t, "fe80::3", mldV2Report(3,
			mldRecord(rtype, "ff02::c", 1, "2001:db8::1"),
			mldRecord(rtype, "2001:db8::5", 0),
			mldRecord(4, "ff02::fb", 0))))
		if ev.Service != "mld-joined-mdns" || ev.Summary != "mldv2 report" {
			t.Errorf("type %d: Service %q Summary %q, want only the mDNS join", rtype, ev.Service, ev.Summary)
		}
	}
}

// TestMLDReportV2RecordCap: only the first 64 records are read. Declaring 70
// records but holding 64 is fine (the rest are never looked at), a join in the
// 65th is not read, and a 66th record that would be invalid (a known type with
// a non-multicast group) is never validated.
func TestMLDReportV2RecordCap(t *testing.T) {
	var recs [][]byte
	for i := 0; i < 64; i++ {
		recs = append(recs, mldRecord(4, "ff02::1:ff00:3", 0))
	}
	ev := mustMLD(t, mldFrame(t, "fe80::3", mldV2Report(70, recs...)))
	if ev.Service != "" || ev.Summary != "mldv2 report" {
		t.Errorf("64 records declared as 70: %+v", ev)
	}
	ev = mustMLD(t, mldFrame(t, "fe80::3", mldV2Report(66, append(recs, mldRecord(4, "ff02::fb", 0), mldRecord(4, "2001:db8::1", 0))...)))
	if ev.Service != "" {
		t.Errorf("a join in the 65th record was read: Service %q", ev.Service)
	}
	// The 64th record is still read.
	recs[63] = mldRecord(4, "ff02::fb", 0)
	ev = mustMLD(t, mldFrame(t, "fe80::3", mldV2Report(64, recs...)))
	if ev.Service != "mld-joined-mdns" {
		t.Errorf("the 64th record was not read: Service %q", ev.Service)
	}
}

// TestMLDEnvelope: hop limit 1, code 0 and a link-local unicast source are
// required. Checked on a v2 Report, the type that may legally use "::".
func TestMLDEnvelope(t *testing.T) {
	msg := mldV2Report(1, mldRecord(4, "ff02::fb", 0))
	if _, ok := mldParse(mldFrame(t, "fe80::1", msg)); !ok {
		t.Fatal("the good frame was rejected")
	}
	rejectedMLD(t, "hop limit 255", mldFrameHop(t, "fe80::1", 255, msg))
	bad := append([]byte(nil), msg...)
	bad[1] = 1
	rejectedMLD(t, "code 1", mldFrame(t, "fe80::1", bad))
	for _, src := range []string{
		"2001:db8::1",        // global
		"::",                 // unspecified (a v2 Report may use it during DAD)
		"::ffff:169.254.0.1", // IPv4-mapped link-local: prints as plain IPv4
		"fe7f::1",            // just below fe80::/10
	} {
		rejectedMLD(t, "from "+src, mldFrame(t, src, msg))
	}
	// The whole of fe80::/10 is link-local.
	if _, ok := mldParse(mldFrame(t, "febf::1", msg)); !ok {
		t.Error("febf::1 is link-local and was rejected")
	}
	// Other ICMPv6 types and non-MLD frames are not MLD.
	for _, typ := range []byte{0, 1, 128, 129, 133, 134, 135, 136, 137, 142, 144, 145, 255} {
		msg := cat(icmp6(typ, 0), make([]byte, 20), a16("ff02::fb"))
		rejectedMLD(t, fmt.Sprintf("type %d", typ), mldFrame(t, "fe80::1", msg))
	}
	rejectedMLD(t, "ICMPv6 header only", mldFrame(t, "fe80::1", icmp6(130, 0)))
	rejectedMLD(t, "not IPv6", []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 1, 8, 0})
	rejectedMLD(t, "empty", nil)
}

// TestMLDRouterAlert: RFC 2710/3810 put a Router Alert option (value 0) in a
// Hop-by-Hop header on every MLD message, so one without it, or with another
// value, is not MLD.
func TestMLDRouterAlert(t *testing.T) {
	msg := mldV1(131, "ff02::fb")
	frame := func(nh layers.IPProtocol, ext []byte) []byte {
		return ndpPacket(t, "fe80::1", 1, nh, cat(ext, msg))
	}
	rejectedMLD(t, "no extension header", frame(layers.IPProtocolICMPv6, nil))
	// Hop-by-Hop with only padding.
	rejectedMLD(t, "Hop-by-Hop without Router Alert", frame(layers.IPProtocolIPv6HopByHop, []byte{58, 0, 1, 4, 0, 0, 0, 0}))
	// Value 1 is RSVP, 2 is Active Networks; not MLD.
	rejectedMLD(t, "Router Alert value 1", frame(layers.IPProtocolIPv6HopByHop, []byte{58, 0, 5, 2, 0, 1, 1, 0}))
	rejectedMLD(t, "Router Alert value 256", frame(layers.IPProtocolIPv6HopByHop, []byte{58, 0, 5, 2, 1, 0, 1, 0}))
	// Another option type with the same bytes, and a Router Alert of the
	// wrong length (the option runs on into the padding).
	rejectedMLD(t, "option type 6", frame(layers.IPProtocolIPv6HopByHop, []byte{58, 0, 6, 2, 0, 0, 1, 0}))
	rejectedMLD(t, "Router Alert length 3", frame(layers.IPProtocolIPv6HopByHop, []byte{58, 0, 5, 3, 0, 0, 0, 0}))
	rejectedMLD(t, "Router Alert length 0", frame(layers.IPProtocolIPv6HopByHop, []byte{58, 0, 5, 0, 1, 2, 0, 0}))
	// A Destination Options header is not a Hop-by-Hop header.
	rejectedMLD(t, "Router Alert in Destination Options", frame(layers.IPProtocolIPv6Destination, []byte{58, 0, 5, 2, 0, 0, 1, 0}))
	// A Hop-by-Hop header that cannot be decoded.
	rejectedMLD(t, "truncated Hop-by-Hop", ndpPacket(t, "fe80::1", 1, layers.IPProtocolIPv6HopByHop, []byte{58, 5, 5, 2, 0, 0}))
	// The same frame that is accepted: Router Alert value 0.
	if _, ok := mldParse(frame(layers.IPProtocolIPv6HopByHop, mldRA)); !ok {
		t.Fatal("a Router Alert with value 0 was rejected")
	}
	// Pad1 before it, a longer header with the Router Alert after a PadN, and
	// a Destination Options header after the Hop-by-Hop one.
	for name, ext := range map[string][]byte{
		"Pad1 first":          {58, 0, 0, 0, 5, 2, 0, 0},
		"after a PadN":        {58, 1, 1, 4, 0, 0, 0, 0, 5, 2, 0, 0, 1, 2, 0, 0},
		"Destination Options": cat([]byte{60, 0, 5, 2, 0, 0, 1, 0}, []byte{58, 0, 1, 4, 0, 0, 0, 0}),
	} {
		if _, ok := mldParse(frame(layers.IPProtocolIPv6HopByHop, ext)); !ok {
			t.Errorf("%s: a valid Router Alert header was rejected", name)
		}
	}
}

// TestMLDServiceNeverForged: whatever groups a message holds, the Service
// is one of the fixed labels, so it can never read as a routing
// authentication or DTP finding. Checked over every group in the table.
func TestMLDServiceNeverForged(t *testing.T) {
	var recs [][]byte
	for g := range mldGroups {
		recs = append(recs, cat([]byte{4, 0, 0, 0}, g[:]))
	}
	ev := mustMLD(t, mldFrame(t, "fe80::3", mldV2Report(len(recs), recs...)))
	if routingShape(ev.Service) || dtpLabelRe.MatchString(ev.Service) || !strings.HasPrefix(ev.Service, "mld-joined-") {
		t.Errorf("Service %q has a forged shape", ev.Service)
	}
	if got := strings.Count(ev.Service, "+") + 1; got != len(mldGroups) {
		t.Errorf("Service %q names %d groups, want %d", ev.Service, got, len(mldGroups))
	}
	// The querier label is fixed too.
	if q := mustMLD(t, mldFrame(t, "fe80::1", mldV1(130, "::"))); routingShape(q.Service) || dtpLabelRe.MatchString(q.Service) {
		t.Errorf("querier Service %q has a forged shape", q.Service)
	}
}
