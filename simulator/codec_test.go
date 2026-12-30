package simulator

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math/rand/v2"
	"testing"

	"github.com/glebvmx/rattler-arp/oracle"
)

func runCodec(ctx context.Context, worker string, payloads [][]byte) error {
	var input []byte
	for i, p := range payloads {
		if len(p) > maxPayload || len(input)+4+len(p) > maxTraceBytes {
			return fmt.Errorf("codec record %d exceeds input limits", i+1)
		}
		input = binary.LittleEndian.AppendUint32(input, uint32(len(p)))
		input = append(input, p...)
	}
	return runWorker(ctx, worker, []string{"--codec"}, input, func(out io.Reader) error {
		return compareCodec(out, payloads)
	})
}

func compareCodec(out io.Reader, payloads [][]byte) error {
	r := bufio.NewReader(out)
	for i, p := range payloads {
		if err := checkPacket(r, p); err != nil {
			return fmt.Errorf("codec record %d (length=%d prefix=%x): %w", i+1, len(p), p[:min(28, len(p))], err)
		}
	}
	if _, err := r.ReadByte(); err != io.EOF {
		if err != nil {
			return err
		}
		return fmt.Errorf("trailing codec output")
	}
	return nil
}

func checkPacket(r *bufio.Reader, raw []byte) error {
	ok, err := r.ReadByte()
	if err != nil {
		return fmt.Errorf("reading decode status: %w", err)
	}
	want, decodeErr := oracle.Decode(raw)
	if ok > 1 || (ok == 1) != (decodeErr == nil) {
		return fmt.Errorf("decode status %d, expected valid=%t", ok, decodeErr == nil)
	}
	if ok == 0 {
		return nil
	}
	var got struct {
		Packet oracle.Packet
		Wire   [28]byte
	}
	if err := binary.Read(r, binary.LittleEndian, &got); err != nil {
		return fmt.Errorf("reading decoded packet and encoded bytes: %w", err)
	}
	if got.Packet != want {
		return fmt.Errorf("decoded %+v, want %+v", got.Packet, want)
	}
	encoded, err := oracle.Encode(want)
	if err != nil {
		return fmt.Errorf("oracle re-encode: %w", err)
	}
	if got.Wire != encoded || !bytes.Equal(got.Wire[:], raw) {
		return fmt.Errorf("encoded %x, want %x", got.Wire, encoded)
	}
	return nil
}

func TestCodecDifferential(t *testing.T) {
	worker := workerPath(t)
	req := packet(1, 2, 1)
	cases := [][]byte{req, packet(2, 3, 1), packet(1, 2, 2), packet(2, 2, 2)}
	for n := range 28 {
		cases = append(cases, req[:n])
	}
	for _, n := range []int{29, 256, maxPayload} {
		b := make([]byte, n)
		copy(b, req)
		cases = append(cases, b)
	}
	for i := range 28 {
		for bit := range 8 {
			b := bytes.Clone(req)
			b[i] ^= 1 << bit
			cases = append(cases, b)
		}
	}
	for _, off := range []int{0, 2, 6} {
		b := bytes.Clone(req)
		b[off], b[off+1] = b[off+1], b[off]
		cases = append(cases, b)
	}
	// Sender policy belongs to Step. The codec must preserve these values.
	for _, v := range []byte{0, 0xff} {
		cases = append(cases, append(bytes.Clone(req[:8]), bytes.Repeat([]byte{v}, 20)...))
	}
	r := rand.New(rand.NewPCG(1, 0x617270))
	for i := range 2048 {
		n := 28
		if i%2 != 0 {
			n = r.IntN(97)
		}
		b := make([]byte, n)
		for j := range b {
			b[j] = byte(r.Uint32())
		}
		if i%2 == 0 {
			copy(b, req[:8])
			b[7] = byte(1 + r.IntN(2))
		}
		cases = append(cases, b)
	}
	if err := runCodec(t.Context(), worker, cases); err != nil {
		t.Fatal(err)
	}
	t.Logf("checked %d codec records", len(cases))
}

func TestCodecMutations(t *testing.T) {
	// Independent network-order vector and its little-endian worker output.
	const payload = "0001080006040002021122334455c0000202045566778899c6336403"
	const fields = "0102" + "5544332211020000" + "020200c0" + "9988776655040000" + "036433c6"
	raw, err := hex.DecodeString(payload)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := hex.DecodeString(fields + payload)
	if err != nil {
		t.Fatal(err)
	}
	check := func(b []byte) error {
		return compareCodec(bytes.NewReader(b), [][]byte{raw})
	}
	if err := check(frame); err != nil {
		t.Fatal(err)
	}
	for _, off := range []int{2, 11, 14, 22, 26 + 6, 26 + 14} {
		b := bytes.Clone(frame)
		b[off], b[off+1] = b[off+1], b[off]
		if check(b) == nil {
			t.Errorf("missed swapped bytes at offset %d", off)
		}
	}
	for _, bad := range [][]byte{{0}, {2}, frame[:len(frame)-1], append(bytes.Clone(frame), 0)} {
		if check(bad) == nil {
			t.Errorf("accepted broken codec frame %x", bad)
		}
	}
	raw[6] = 1 // A decoder that truncates opcode 0x0102 to 2 would accept this.
	if check(frame) == nil || check([]byte{0}) != nil {
		t.Error("failed to distinguish the high opcode byte")
	}
}

func FuzzCodecWorker(f *testing.F) {
	worker := workerPath(f)
	f.Add([]byte{})
	f.Add(packet(1, 2, 1))
	f.Add(packet(2, 3, 1))
	bad := packet(1, 2, 1)
	bad[6] = 1
	f.Add(bad)
	f.Fuzz(func(t *testing.T, raw []byte) {
		raw = raw[:min(len(raw), maxPayload)]
		// Also keep a structurally valid record so arbitrary mutations exercise
		// the field decoder and encoder after header validation.
		valid := packet(2, 2, 1)
		copy(valid[8:], raw)
		if err := runCodec(t.Context(), worker, [][]byte{raw, valid}); err != nil {
			t.Fatal(err)
		}
	})
}
