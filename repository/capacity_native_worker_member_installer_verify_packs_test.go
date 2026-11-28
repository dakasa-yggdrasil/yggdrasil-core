package repository

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"
	"testing"
)

// This test-only writer deliberately has no product validation. It supplies
// independently assembled adversarial packets, including illegal identities.
func nativeMemberInstallerPackVector(leaves []nativeMemberInstallerOriginalLeaf) []byte {
	raw := append([]byte(nativeMemberInstallerPackMagic), 0, 0)
	binary.BigEndian.PutUint16(raw[len(nativeMemberInstallerPackMagic):], uint16(len(leaves)))
	for _, leaf := range leaves {
		for _, s := range []string{leaf.item.ID, leaf.item.Kind, leaf.item.BackendID} {
			raw = binary.BigEndian.AppendUint16(raw, uint16(len(s)))
			raw = append(raw, s...)
		}
		raw = binary.BigEndian.AppendUint32(raw, uint32(len(leaf.raw)))
		raw = append(raw, leaf.raw...)
	}
	return raw
}

func nativeMemberInstallerPackLeaf(id, kind, backend string, raw []byte) nativeMemberInstallerOriginalLeaf {
	return nativeMemberInstallerOriginalLeaf{item: nativeMemberCustodyManifestItem{ID: id, Kind: kind, BackendID: backend, Bytes: int64(len(raw)), SHA256: nativeMemberRawSHA(raw)}, raw: raw}
}

func nativeMemberInstallerPhysicalFixture(t *testing.T, physical []nativeMemberInstallerOriginalLeaf) nativeMemberVerifiedCustody {
	t.Helper()
	r, want := custodyFixture(t)
	r.Index.Originals = []nativeMemberCustodyManifestItem{}
	r.Originals = []nativeMemberCustodyOriginal{}
	physical = append([]nativeMemberInstallerOriginalLeaf(nil), physical...)
	sort.Slice(physical, func(i, j int) bool { return physical[i].item.ID < physical[j].item.ID })
	for _, v := range physical {
		r.Index.Originals = append(r.Index.Originals, v.item)
		r.Originals = append(r.Originals, nativeMemberCustodyOriginal{ID: v.item.ID, BytesB64URL: base64.RawURLEncoding.EncodeToString(v.raw)})
	}
	v, e := nativeMemberVerifyCustody(custodySign(t, r), want)
	if e != nil {
		t.Fatal("physical framing must pass existing signature/tuple/hash verifier first", e)
	}
	t.Cleanup(func() { _ = v.Close() })
	return v
}

func TestNativeMemberInstallerOriginalPackIndependentLiteralAndStrictFraming(t *testing.T) {
	raw, e := hex.DecodeString("6e61746976652d706c6163656d656e742d6f726967696e616c2d7061636b2d763100000100016100016b0001620000000300ff0a")
	if e != nil {
		t.Fatal(e)
	}
	got, e := nativeMemberInstallerDecodePack(raw)
	if e != nil || len(got) != 1 || got[0].item != nativeMemberInstallerPackLeaf("a", "k", "b", []byte{0, 255, 10}).item || !bytes.Equal(got[0].raw, []byte{0, 255, 10}) {
		t.Fatal("literal pack changed identity or opaque original bytes", e)
	}
	got[0].raw[0] = 1
	if raw[len(raw)-3] != 0 {
		t.Fatal("decoded raw bytes alias their physical carrier")
	}
	for n := range len(raw) {
		if _, e := nativeMemberInstallerDecodePack(raw[:n]); e == nil {
			t.Fatalf("truncated pack accepted at byte %d", n)
		}
	}
	for _, leaves := range [][]nativeMemberInstallerOriginalLeaf{
		{nativeMemberInstallerPackLeaf("packed/000", "k", "b", []byte("raw"))},
		{nativeMemberInstallerPackLeaf("a", nativeMemberInstallerPackKind, "b", raw)},
		{nativeMemberInstallerPackLeaf("a\n", "k", "b", []byte("raw"))},
		{nativeMemberInstallerPackLeaf("a", "k", "", []byte("raw"))},
		{nativeMemberInstallerPackLeaf("a", "k", "b", nil)},
		{nativeMemberInstallerPackLeaf("b", "k", "b", []byte("b")), nativeMemberInstallerPackLeaf("a", "k", "b", []byte("a"))},
		{nativeMemberInstallerPackLeaf("a", "k", "b", []byte("a")), nativeMemberInstallerPackLeaf("a", "k", "b", []byte("a"))},
	} {
		if _, e := nativeMemberInstallerDecodePack(nativeMemberInstallerPackVector(leaves)); e == nil {
			t.Fatal("reserved/nested/empty/unsorted/duplicate logical original accepted")
		}
	}
	for _, fault := range []string{"magic", "zero-count", "large-count", "field-length", "raw-length", "trailing"} {
		t.Run(fault, func(t *testing.T) {
			v := bytes.Clone(raw)
			switch fault {
			case "magic":
				v[0] ^= 1
			case "zero-count":
				binary.BigEndian.PutUint16(v[len(nativeMemberInstallerPackMagic):], 0)
			case "large-count":
				binary.BigEndian.PutUint16(v[len(nativeMemberInstallerPackMagic):], 513)
			case "field-length":
				binary.BigEndian.PutUint16(v[len(nativeMemberInstallerPackMagic)+2:], 129)
			case "raw-length":
				binary.BigEndian.PutUint32(v[len(v)-7:], 0xffffffff)
			case "trailing":
				v = append(v, 0)
			}
			if _, e := nativeMemberInstallerDecodePack(v); e == nil {
				t.Fatal("invalid binary framing accepted")
			}
		})
	}
}

func TestNativeMemberInstallerOriginalPackAuthenticated512LeavesAndDirect256KiB(t *testing.T) {
	_, want := custodyFixture(t)
	leaves := make([]nativeMemberInstallerOriginalLeaf, 0, 512)
	for i := range 512 {
		id := fmt.Sprintf("service/%03d", i)
		leaves = append(leaves, nativeMemberInstallerPackLeaf(id, "http", "backend-ci", []byte(id+"\x00exact-original")))
	}
	packed := nativeMemberInstallerPackLeaf("packed/000", nativeMemberInstallerPackKind, "installer-local", nativeMemberInstallerPackVector(leaves))
	verified := nativeMemberInstallerPhysicalFixture(t, []nativeMemberInstallerOriginalLeaf{packed})
	set, e := nativeMemberInstallerOriginals(verified, nativeMemberInstallerPackMode, want.Now)
	if e != nil || len(set.values) != 512 || len(set.index.Originals) != 1 || set.exhausted() {
		t.Fatal("logical roster was truncated or confused with physical custody", e)
	}
	defer set.close()
	for _, leaf := range leaves {
		raw, e := set.take(leaf.item.ID, leaf.item.Kind, leaf.item.BackendID)
		if e != nil || !bytes.Equal(raw, leaf.raw) || nativeMemberRawSHA(raw) != leaf.item.SHA256 {
			t.Fatal("unpacking reencoded a signed original", e)
		}
	}
	if !set.exhausted() {
		t.Fatal("all logical leaves were not independently consumed")
	}
	large := nativeMemberInstallerPackLeaf("z-large", "http", "backend-ci", bytes.Repeat([]byte{255}, nativeMemberCustodyMaxOriginalBytes))
	one := nativeMemberInstallerPackLeaf("packed/000", nativeMemberInstallerPackKind, "installer-local", nativeMemberInstallerPackVector(leaves[:1]))
	direct := nativeMemberInstallerPhysicalFixture(t, []nativeMemberInstallerOriginalLeaf{large, one})
	mixed, e := nativeMemberInstallerOriginals(direct, nativeMemberInstallerPackMode, want.Now)
	if e != nil || len(mixed.values) != 2 {
		t.Fatal("near-limit raw original could not remain direct beside a pack", e)
	}
	defer mixed.close()
	raw, e := mixed.take(large.item.ID, large.item.Kind, large.item.BackendID)
	if e != nil || !bytes.Equal(raw, large.raw) {
		t.Fatal("direct 256KiB leaf was enlarged, truncated or normalized", e)
	}
	if mixed.exhausted() {
		t.Fatal("unconsumed packed original disappeared from closure")
	}
	if out, e := nativeMemberInstallerOriginals(verified, "", want.Now); e == nil || out != nil {
		t.Fatal("unprotected/legacy encoding mode expanded binary input")
	}
}

func TestNativeMemberInstallerOriginalPackRejectsGlobalDuplicatesAndPhysicalAliases(t *testing.T) {
	_, want := custodyFixture(t)
	leaf := nativeMemberInstallerPackLeaf("a", "http", "backend-ci", []byte("exact"))
	pack := func(id, backend string, leaves []nativeMemberInstallerOriginalLeaf) nativeMemberInstallerOriginalLeaf {
		return nativeMemberInstallerPackLeaf(id, nativeMemberInstallerPackKind, backend, nativeMemberInstallerPackVector(leaves))
	}
	for _, physical := range [][]nativeMemberInstallerOriginalLeaf{
		{pack("packed/000", "installer-local", []nativeMemberInstallerOriginalLeaf{leaf}), pack("packed/001", "installer-local", []nativeMemberInstallerOriginalLeaf{leaf})},
		{leaf, pack("packed/000", "installer-local", []nativeMemberInstallerOriginalLeaf{leaf})},
		{pack("packed/001", "installer-local", []nativeMemberInstallerOriginalLeaf{leaf})},
		{pack("packed/000", "foreign", []nativeMemberInstallerOriginalLeaf{leaf})},
		{pack("not-a-pack-id", "installer-local", []nativeMemberInstallerOriginalLeaf{leaf})},
		{nativeMemberInstallerPackLeaf("packed/000", "http", "installer-local", []byte("not a pack"))},
	} {
		verified := nativeMemberInstallerPhysicalFixture(t, physical)
		if out, e := nativeMemberInstallerOriginals(verified, nativeMemberInstallerPackMode, want.Now); e == nil || out != nil {
			t.Fatal("signed framing hid global duplicate/physical pack identity ambiguity")
		}
	}
	leaves := make([]nativeMemberInstallerOriginalLeaf, 0, 513)
	for i := range 513 {
		leaves = append(leaves, nativeMemberInstallerPackLeaf(fmt.Sprintf("service/%03d", i), "http", "backend-ci", []byte("raw")))
	}
	verified := nativeMemberInstallerPhysicalFixture(t, []nativeMemberInstallerOriginalLeaf{pack("packed/000", "installer-local", leaves[:512]), pack("packed/001", "installer-local", leaves[512:])})
	if out, e := nativeMemberInstallerOriginals(verified, nativeMemberInstallerPackMode, want.Now); e == nil || out != nil {
		t.Fatal("global decoded roster exceeded 512 despite each valid physical pack")
	}
}
