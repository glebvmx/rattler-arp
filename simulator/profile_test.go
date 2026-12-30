package simulator

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"testing"

	"github.com/glebvmx/rattler-arp/oracle"
)

type profileInput struct {
	Profile oracle.Profile
	Payload []byte
}

// Check the decoded fields independently of the re-encoded payload. Size all
// reads from the reference result, including the four variable-width fields.
func checkProfile(r io.Reader, input profileInput) ([]byte, error) {
	a, err := oracle.DecodeProfile(input.Profile, input.Payload)
	want := []byte{0}
	payloadLen := 0
	if err == nil {
		raw, err := oracle.EncodeProfile(input.Profile, a)
		if err != nil || !bytes.Equal(raw, input.Payload) {
			return nil, fmt.Errorf("oracle round-trip failed: %v", err)
		}
		want = []byte{1, a.Op}
		for _, addr := range [][]byte{a.SHA, a.SPA, a.THA, a.TPA} {
			want = binary.LittleEndian.AppendUint16(want, uint16(len(addr)))
			want = append(want, addr...)
		}
		want = append(want, raw...)
		payloadLen = len(raw)
	}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(r, got); err != nil {
		return nil, err
	}
	for i := range got {
		if got[i] != want[i] {
			return nil, fmt.Errorf("output byte %d = %02x, want %02x", i, got[i], want[i])
		}
	}
	if payloadLen == 0 {
		return nil, nil
	}
	return got[len(got)-payloadLen:], nil
}

func TestProfileTranscript(t *testing.T) {
	p := oracle.Profile{Hardware: 0x1234, Protocol: 0x88b5, HLen: 1, PLen: 2}
	c := profileInput{p, []byte{0x12, 0x34, 0x88, 0xb5, 1, 2, 0, 2, 3, 4, 5, 6, 7, 8}}
	wire := append([]byte{1, 2, 1, 0, 3, 2, 0, 4, 5, 1, 0, 6, 2, 0, 7, 8}, c.Payload...)
	if got, err := checkProfile(bytes.NewReader(wire), c); err != nil || !bytes.Equal(got, c.Payload) {
		t.Fatalf("valid transcript returned %x, %v", got, err)
	}
	for i := range wire {
		bad := bytes.Clone(wire)
		bad[i] ^= 1
		if _, err := checkProfile(bytes.NewReader(bad), c); err == nil {
			t.Fatalf("missed mutation at byte %d", i)
		}
	}
}

// Return the last worker payload so the next endpoint consumes real output.
func runProfiles(t *testing.T, worker string, cases []profileInput) []byte {
	t.Helper()
	var b []byte
	for i, c := range cases {
		if len(c.Payload) > maxPayload || len(b)+10+len(c.Payload) > maxTraceBytes {
			t.Fatalf("profile record %d exceeds input limits", i+1)
		}
		b = binary.LittleEndian.AppendUint16(b, c.Profile.Hardware)
		b = binary.LittleEndian.AppendUint16(b, c.Profile.Protocol)
		b = append(b, c.Profile.HLen, c.Profile.PLen)
		b = binary.LittleEndian.AppendUint32(b, uint32(len(c.Payload)))
		b = append(b, c.Payload...)
	}
	var last []byte
	err := runWorker(t.Context(), worker, []string{"--profile"}, b, func(out io.Reader) error {
		r := bufio.NewReader(out)
		for i, c := range cases {
			raw, err := checkProfile(r, c)
			if err != nil {
				return fmt.Errorf("record %d profile %+v input length %d: %w", i+1, c.Profile, len(c.Payload), err)
			}
			last = raw
		}
		if _, err := r.ReadByte(); err != io.EOF {
			return fmt.Errorf("expected EOF after last profile record, got %v", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return last
}

func TestProfilePeers(t *testing.T) {
	worker := workerPath(t)
	p := oracle.Profile{Hardware: 0x1234, Protocol: 0x88b5, HLen: 2, PLen: 3}
	leg := func(label string, profile oracle.Profile, payload []byte, accepted bool) []byte {
		t.Helper()
		c := profileInput{profile, payload}
		out := runProfiles(t, worker, []profileInput{c})
		if (out != nil) != accepted {
			t.Fatalf("%s expected accepted=%v", label, accepted)
		}
		record, err := json.Marshal(struct {
			Leg      string
			Input    profileInput
			Accepted bool
			Output   []byte
		}{label, c, accepted, out})
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("profile-evidence %s", record)
		return out
	}
	// The fixture supplies the endpoint semantics. The general codec does
	// not assign a cache policy or invent a reply for an opaque address type.
	req := []byte{0x12, 0x34, 0x88, 0xb5, 2, 3, 0, 1, 0x10, 0x20, 1, 2, 3, 0, 0, 4, 5, 6}
	sent := leg("request", p, req, true)
	wrong := p
	wrong.Protocol++
	leg("unsupported", wrong, sent, false)
	received := leg("retry", p, sent, true)
	a, err := oracle.DecodeProfile(p, received)
	if err != nil || a.Op != 1 || !bytes.Equal(a.TPA, []byte{4, 5, 6}) {
		t.Fatalf("unexpected request %+v, %v", a, err)
	}
	answer, err := oracle.EncodeProfile(p, oracle.Addresses{
		Op: 2, SHA: []byte{0x30, 0x40}, SPA: a.TPA, THA: a.SHA, TPA: a.SPA,
	})
	if err != nil {
		t.Fatal(err)
	}
	reply := leg("reply", p, answer, true)
	got := leg("receive", p, reply, true)
	want := []byte{0x12, 0x34, 0x88, 0xb5, 2, 3, 0, 2, 0x30, 0x40, 4, 5, 6, 0x10, 0x20, 1, 2, 3}
	if !bytes.Equal(got, want) {
		t.Fatalf("reply %x, want %x", got, want)
	}
}

// Construct input independently of the oracle, including invalid profiles
// whose headers nevertheless match the caller's explicit selection.
func profileRecord(p oracle.Profile, op byte) profileInput {
	b := make([]byte, 8+2*int(p.HLen)+2*int(p.PLen))
	binary.BigEndian.PutUint16(b, p.Hardware)
	binary.BigEndian.PutUint16(b[2:], p.Protocol)
	b[4], b[5], b[7] = p.HLen, p.PLen, op
	for i := 8; i < len(b); i++ {
		b[i] = byte(i ^ (i >> 8))
	}
	return profileInput{p, b}
}

func TestProfileDifferential(t *testing.T) {
	worker := workerPath(t)
	fixed := oracle.Profile{Hardware: 1, Protocol: 0x0800, HLen: 6, PLen: 4}
	cases := []profileInput{{fixed, packet(1, 2, 1)}, {fixed, packet(2, 3, 1)}}
	// Swapping the two lengths preserves the total but changes every pair.
	swapped := profileRecord(oracle.Profile{Hardware: 2, Protocol: 3, HLen: 2, PLen: 3}, 1)
	swapped.Profile.HLen, swapped.Profile.PLen = 3, 2
	cases = append(cases, swapped)
	p := oracle.Profile{Hardware: 0xffff, Protocol: 0xffff, HLen: 255, PLen: 255}
	largest := profileRecord(p, 2)
	for n := range len(largest.Payload) {
		cases = append(cases, profileInput{p, largest.Payload[:n]})
	}
	long := make([]byte, maxPayload)
	copy(long, largest.Payload)
	cases = append(cases, profileInput{p, long[:1029]}, profileInput{p, long})
	for i := range 8 {
		b := bytes.Clone(largest.Payload)
		b[i] ^= 1
		cases = append(cases, profileInput{p, b})
	}
	for _, profile := range []oracle.Profile{
		{Hardware: 0, Protocol: 2, HLen: 1, PLen: 1},
		{Hardware: 2, Protocol: 0, HLen: 1, PLen: 1},
		{Hardware: 1, Protocol: 2, HLen: 5, PLen: 4},
		{Hardware: 2, Protocol: 0x0800, HLen: 6, PLen: 5},
		{Hardware: 1, Protocol: 2, HLen: 6, PLen: 1},
		{Hardware: 2, Protocol: 0x0800, HLen: 1, PLen: 4},
	} {
		cases = append(cases, profileRecord(profile, 1))
	}
	cases = append(cases, profileRecord(p, 0), profileRecord(p, 3))
	// Span all widths, including sums over 255 and opposite field boundaries.
	for i := range 256 {
		p.HLen, p.PLen = uint8(i), uint8(i)
		cases = append(cases, profileRecord(p, 1))
		p.PLen = uint8(255 - i)
		cases = append(cases, profileRecord(p, 2))
	}
	runProfiles(t, worker, cases)
	t.Logf("checked %d profile records", len(cases))
}

func FuzzProfileWorker(f *testing.F) {
	worker := workerPath(f)
	f.Add(uint16(1), uint16(0x0800), uint8(6), uint8(4), packet(1, 2, 1))
	f.Add(uint16(0), uint16(0), uint8(0), uint8(0), []byte{})
	f.Add(uint16(0xffff), uint16(0xffff), uint8(255), uint8(255), []byte{0xff})
	f.Fuzz(func(t *testing.T, hw, proto uint16, h, n uint8, raw []byte) {
		p := oracle.Profile{Hardware: hw, Protocol: proto, HLen: h, PLen: n}
		opaque := oracle.Profile{Hardware: 0x1234, Protocol: 0x88b5, HLen: max(h, 1), PLen: max(n, 1)}
		valid := profileRecord(opaque, 2)
		copy(valid.Payload[8:], raw)
		runProfiles(t, worker, []profileInput{
			{p, raw[:min(len(raw), maxPayload)]}, profileRecord(p, 1), valid,
		})
	})
}
