package repository

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"testing"
)

// CI-only vector assembly does not call the product decoder or a System codec.
func nativeMemberInstallerZlibVector(t *testing.T, decoded []byte, dictionary []byte) []byte {
	t.Helper()
	var stream bytes.Buffer
	var w *zlib.Writer
	var e error
	if dictionary == nil {
		w, e = zlib.NewWriterLevel(&stream, zlib.BestSpeed)
	} else {
		w, e = zlib.NewWriterLevelDict(&stream, zlib.BestSpeed, dictionary)
	}
	if e != nil {
		t.Fatal(e)
	}
	if _, e = w.Write(decoded); e != nil {
		t.Fatal(e)
	}
	if e = w.Close(); e != nil {
		t.Fatal(e)
	}
	raw := append([]byte{}, nativeMemberInstallerZlibPackMagic...)
	raw = binary.BigEndian.AppendUint32(raw, uint32(len(decoded)))
	raw = binary.BigEndian.AppendUint32(raw, uint32(stream.Len()))
	return append(raw, stream.Bytes()...)
}

func TestNativeMemberInstallerZlibPackIndependentLiteralAndClosedStream(t *testing.T) {
	// Independently assembled RFC1950 stream: stored DEFLATE block plus Adler32.
	// The inner bytes are the already frozen v1 a/k/b/00ff0a literal.
	raw, e := hex.DecodeString("6e61746976652d706c6163656d656e742d6f726967696e616c2d7061636b2d7a6c69622d763200000000340000003f7801013400cbff6e61746976652d706c6163656d656e742d6f726967696e616c2d7061636b2d763100000100016100016b0001620000000300ff0ada7c0ece")
	if e != nil {
		t.Fatal(e)
	}
	got, e := nativeMemberInstallerDecodeZlibPack(context.Background(), raw)
	want := nativeMemberInstallerPackLeaf("a", "k", "b", []byte{0, 255, 10})
	if e != nil || len(got) != 1 || got[0].item != want.item || !bytes.Equal(got[0].raw, want.raw) {
		t.Fatal("independent stream changed exact original bytes/hash", e)
	}
	got[0].raw[0] = 42
	again, e := nativeMemberInstallerDecodeZlibPack(context.Background(), raw)
	if e != nil || again[0].raw[0] != 0 {
		t.Fatal("owned decoded leaves alias another decode")
	}
	for n := range len(raw) {
		if _, e := nativeMemberInstallerDecodeZlibPack(context.Background(), raw[:n]); e == nil {
			t.Fatalf("truncated compressed carrier accepted at byte %d", n)
		}
	}
	header := len(nativeMemberInstallerZlibPackMagic) + 8
	for _, fault := range []string{"magic", "zero-decoded", "huge-decoded", "short-decoded", "long-decoded", "compressed-length", "checksum", "trailing", "second-stream", "dictionary", "physical-bound"} {
		t.Run(fault, func(t *testing.T) {
			v := bytes.Clone(raw)
			switch fault {
			case "magic":
				v[0] ^= 1
			case "zero-decoded":
				binary.BigEndian.PutUint32(v[header-8:header-4], 0)
			case "huge-decoded":
				binary.BigEndian.PutUint32(v[header-8:header-4], nativeMemberInstallerDecodedPack+1)
			case "short-decoded":
				binary.BigEndian.PutUint32(v[header-8:header-4], 51)
			case "long-decoded":
				binary.BigEndian.PutUint32(v[header-8:header-4], 53)
			case "compressed-length":
				binary.BigEndian.PutUint32(v[header-4:header], 62)
			case "checksum":
				v[len(v)-1] ^= 1
			case "trailing":
				v = append(v, 0)
				binary.BigEndian.PutUint32(v[header-4:header], uint32(len(v)-header))
			case "second-stream":
				v = append(v, raw[header:]...)
				binary.BigEndian.PutUint32(v[header-4:header], uint32(len(v)-header))
			case "dictionary":
				v = nativeMemberInstallerZlibVector(t, nativeMemberInstallerPackVector([]nativeMemberInstallerOriginalLeaf{want}), []byte("dictionary"))
			case "physical-bound":
				v = append(v, make([]byte, nativeMemberCustodyMaxOriginalBytes+1-len(v))...)
			}
			if _, e := nativeMemberInstallerDecodeZlibPack(context.Background(), v); e == nil {
				t.Fatal("open/oversized/invalid compressed framing accepted")
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if leaves, e := nativeMemberInstallerDecodeZlibPack(ctx, raw); e == nil || leaves != nil {
		t.Fatal("canceled context produced decoded leaves")
	}
}

func TestNativeMemberInstallerZlibPackAuthenticatedDecodedBudgetAndModeIsolation(t *testing.T) {
	_, want := custodyFixture(t)
	physical := []nativeMemberInstallerOriginalLeaf{}
	expected := map[string]nativeMemberCustodyManifestItem{}
	for pack := range 16 {
		leaves := []nativeMemberInstallerOriginalLeaf{}
		for i := range 4 {
			leaves = append(leaves, nativeMemberInstallerPackLeaf(fmt.Sprintf("leaf/%02d/%d", pack, i), "http", "ci", bytes.Repeat([]byte{byte(pack)}, nativeMemberCustodyMaxOriginalBytes)))
		}
		inner := nativeMemberInstallerPackVector(leaves)
		last := &leaves[len(leaves)-1]
		last.raw = last.raw[:len(last.raw)-(len(inner)-nativeMemberInstallerDecodedPack)]
		last.item.Bytes, last.item.SHA256 = int64(len(last.raw)), nativeMemberRawSHA(last.raw)
		inner = nativeMemberInstallerPackVector(leaves)
		for _, leaf := range leaves {
			expected[leaf.item.ID] = leaf.item
		}
		if len(inner) != nativeMemberInstallerDecodedPack {
			t.Fatal("CI fixture must use the exact decoded pack boundary")
		}
		if _, e := nativeMemberInstallerDecodePack(inner); e == nil {
			t.Fatal("v1 decoded pack bound was silently raised")
		}
		body := nativeMemberInstallerZlibVector(t, inner, nil)
		physical = append(physical, nativeMemberInstallerPackLeaf(fmt.Sprintf("packed2/%03d", pack), nativeMemberInstallerZlibPackKind, "installer-local", body))
	}
	verified := nativeMemberInstallerPhysicalFixture(t, physical)
	set, e := nativeMemberInstallerOriginalsContext(context.Background(), verified, nativeMemberInstallerZlibPackMode, want.Now)
	if e != nil || len(set.values) != 64 || set.encoding != nativeMemberInstallerZlibPackMode {
		t.Fatal("exact 16MiB inner grammar was rejected or truncated", e)
	}
	defer set.close()
	for id, value := range set.values {
		raw, e := set.take(id, value.kind, value.backend)
		if e != nil || int64(len(raw)) != expected[id].Bytes || nativeMemberRawSHA(raw) != expected[id].SHA256 {
			t.Fatal("signed original was lost after decompression")
		}
	}
	if !set.exhausted() {
		t.Fatal("complete logical set was not consumed")
	}
	if out, e := nativeMemberInstallerOriginals(verified, nativeMemberInstallerPackMode, want.Now); e == nil || out != nil {
		t.Fatal("v2 compressed carrier was accepted in v1 mode")
	}
	plusOne := append(append([]nativeMemberInstallerOriginalLeaf{}, physical...), nativeMemberInstallerPackLeaf("z-direct", "http", "ci", []byte{1}))
	over := nativeMemberInstallerPhysicalFixture(t, plusOne)
	if out, e := nativeMemberInstallerOriginals(over, nativeMemberInstallerZlibPackMode, want.Now); e == nil || out != nil {
		t.Fatal("16MiB decoded budget ignored a direct original")
	}
	old := nativeMemberInstallerPackLeaf("packed/000", nativeMemberInstallerPackKind, "installer-local", nativeMemberInstallerPackVector([]nativeMemberInstallerOriginalLeaf{nativeMemberInstallerPackLeaf("a", "k", "b", []byte{1})}))
	oldVerified := nativeMemberInstallerPhysicalFixture(t, []nativeMemberInstallerOriginalLeaf{old})
	if out, e := nativeMemberInstallerOriginals(oldVerified, nativeMemberInstallerZlibPackMode, want.Now); e == nil || out != nil {
		t.Fatal("v1 pack was treated as an ordinary v2 leaf")
	}
	large := nativeMemberInstallerPackLeaf("z-direct", "http", "ci", bytes.Repeat([]byte{255}, nativeMemberCustodyMaxOriginalBytes))
	direct := nativeMemberInstallerPhysicalFixture(t, []nativeMemberInstallerOriginalLeaf{large})
	directSet, e := nativeMemberInstallerOriginals(direct, nativeMemberInstallerZlibPackMode, want.Now)
	if e != nil {
		t.Fatal("incompressible near-limit original must be allowed to remain direct", e)
	}
	defer directSet.close()
	raw, e := directSet.take(large.item.ID, large.item.Kind, large.item.BackendID)
	if e != nil || !bytes.Equal(raw, large.raw) || nativeMemberRawSHA(raw) != large.item.SHA256 {
		t.Fatal("direct v2 original changed bytes/hash")
	}
}

func TestNativeMemberInstallerZlibPackRejectsNestedDuplicateAndGlobalOverflow(t *testing.T) {
	_, want := custodyFixture(t)
	leaf := nativeMemberInstallerPackLeaf("a", "k", "b", []byte("original"))
	for _, leaves := range [][]nativeMemberInstallerOriginalLeaf{
		{nativeMemberInstallerPackLeaf("packed/000", "k", "b", []byte{1})},
		{nativeMemberInstallerPackLeaf("packed2/000", "k", "b", []byte{1})},
		{nativeMemberInstallerPackLeaf("a", nativeMemberInstallerZlibPackKind, "b", []byte{1})},
		{nativeMemberInstallerPackLeaf("a", nativeMemberInstallerPackKind, "b", []byte{1})},
		{nativeMemberInstallerPackLeaf("a", "k", "b", make([]byte, nativeMemberCustodyMaxOriginalBytes+1))},
		{leaf, leaf}, {},
	} {
		raw := nativeMemberInstallerZlibVector(t, nativeMemberInstallerPackVector(leaves), nil)
		if _, e := nativeMemberInstallerDecodeZlibPack(context.Background(), raw); e == nil {
			t.Fatal("nested/reserved/duplicate/oversized/empty inner leaf set accepted")
		}
	}
	pack := func(id, backend string, leaves []nativeMemberInstallerOriginalLeaf) nativeMemberInstallerOriginalLeaf {
		return nativeMemberInstallerPackLeaf(id, nativeMemberInstallerZlibPackKind, backend, nativeMemberInstallerZlibVector(t, nativeMemberInstallerPackVector(leaves), nil))
	}
	for _, physical := range [][]nativeMemberInstallerOriginalLeaf{
		{pack("packed2/001", "installer-local", []nativeMemberInstallerOriginalLeaf{leaf})},
		{pack("packed2/000", "foreign", []nativeMemberInstallerOriginalLeaf{leaf})},
		{pack("packed2/000", "installer-local", []nativeMemberInstallerOriginalLeaf{leaf}), leaf},
		{pack("packed2/000", "installer-local", []nativeMemberInstallerOriginalLeaf{leaf}), pack("packed2/001", "installer-local", []nativeMemberInstallerOriginalLeaf{leaf})},
	} {
		verified := nativeMemberInstallerPhysicalFixture(t, physical)
		if out, e := nativeMemberInstallerOriginals(verified, nativeMemberInstallerZlibPackMode, want.Now); e == nil || out != nil {
			t.Fatal("physical identity/global duplicate was hidden by compression")
		}
	}
	leaves := []nativeMemberInstallerOriginalLeaf{}
	for i := range 513 {
		leaves = append(leaves, nativeMemberInstallerPackLeaf(fmt.Sprintf("service/%03d", i), "k", "b", []byte{1}))
	}
	for _, count := range []int{512, 513} {
		physical := []nativeMemberInstallerOriginalLeaf{pack("packed2/000", "installer-local", leaves[:count/2]), pack("packed2/001", "installer-local", leaves[count/2:count])}
		verified := nativeMemberInstallerPhysicalFixture(t, physical)
		out, e := nativeMemberInstallerOriginals(verified, nativeMemberInstallerZlibPackMode, want.Now)
		if count == 512 {
			if e != nil || len(out.values) != 512 {
				t.Fatal("exact 512 logical leaves did not survive compression", e)
			}
			out.close()
		} else if e == nil || out != nil {
			t.Fatal("global 513 logical leaves accepted")
		}
	}
}
