package repository

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
)

const (
	nativeMemberInstallerPackMagic        = "native-placement-original-pack-v1\x00"
	nativeMemberInstallerPackKind         = "native_placement_original_pack_v1"
	nativeMemberInstallerPackMode         = "native_original_packs_v1"
	nativeMemberInstallerMaxLogicalLeaves = 512
)

type nativeMemberInstallerOriginalLeaf struct {
	item nativeMemberCustodyManifestItem
	raw  []byte
}

func (nativeMemberInstallerOriginalLeaf) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberInstallerOriginalLeaf) MarshalJSON() ([]byte, error) { return nil, errNativeMember }

// Called ONLY after the physical custody signature, tuple and each byte/hash
// have been verified. The pack is byte framing, not another semantic original.
func nativeMemberInstallerDecodePack(raw []byte) ([]nativeMemberInstallerOriginalLeaf, error) {
	header := len(nativeMemberInstallerPackMagic) + 2
	if len(raw) < header || len(raw) > nativeMemberCustodyMaxOriginalBytes || !bytes.Equal(raw[:header-2], []byte(nativeMemberInstallerPackMagic)) {
		return nil, errNativeMember
	}
	count := int(binary.BigEndian.Uint16(raw[header-2 : header]))
	if count < 1 || count > nativeMemberInstallerMaxLogicalLeaves {
		return nil, errNativeMember
	}
	pos, previous := header, ""
	leaves := make([]nativeMemberInstallerOriginalLeaf, 0, count)
	ok := false
	defer func() {
		if !ok {
			for _, leaf := range leaves {
				clear(leaf.raw)
			}
		}
	}()
	for range count {
		fields := [3]string{}
		for i := range fields {
			if len(raw)-pos < 2 {
				return nil, errNativeMember
			}
			size := int(binary.BigEndian.Uint16(raw[pos : pos+2]))
			pos += 2
			if size < 1 || size > 128 || size > len(raw)-pos {
				return nil, errNativeMember
			}
			fields[i] = string(raw[pos : pos+size])
			pos += size
			if !nativeMemberCustodyASCII(fields[i]) {
				return nil, errNativeMember
			}
		}
		if len(raw)-pos < 4 {
			return nil, errNativeMember
		}
		size := uint64(binary.BigEndian.Uint32(raw[pos : pos+4]))
		pos += 4
		if size < 1 || size > nativeMemberCustodyMaxOriginalBytes || size > uint64(len(raw)-pos) || fields[0] <= previous || strings.HasPrefix(fields[0], "packed/") || fields[1] == nativeMemberInstallerPackKind {
			return nil, errNativeMember
		}
		body := raw[pos : pos+int(size)]
		pos += int(size)
		item := nativeMemberCustodyManifestItem{ID: fields[0], Kind: fields[1], BackendID: fields[2], Bytes: int64(size), SHA256: nativeMemberRawSHA(body)}
		leaves = append(leaves, nativeMemberInstallerOriginalLeaf{item: item, raw: bytes.Clone(body)})
		previous = fields[0]
	}
	if pos != len(raw) {
		return nil, errNativeMember
	}
	ok = true
	return leaves, nil
}
