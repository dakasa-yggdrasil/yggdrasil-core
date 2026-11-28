package repository

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
)

const (
	nativeMemberInstallerZlibPackMagic = "native-placement-original-pack-zlib-v2\x00"
	nativeMemberInstallerZlibPackKind  = "native_placement_original_zlib_pack_v2"
	nativeMemberInstallerZlibPackMode  = "native_original_packs_zlib_v2"
	nativeMemberInstallerDecodedPack   = 1 << 20
	nativeMemberInstallerDecodedTotal  = 16 << 20
)

func nativeMemberInstallerEncodingValid(mode string) bool {
	return mode == nativeMemberInstallerPackMode || mode == nativeMemberInstallerZlibPackMode
}

func nativeMemberInstallerReservedPack(id, kind string) bool {
	return strings.HasPrefix(id, "packed/") || strings.HasPrefix(id, "packed2/") || kind == nativeMemberInstallerPackKind || kind == nativeMemberInstallerZlibPackKind
}

// The physical custody signature, tuple and all physical hashes must already
// be verified. A compressed carrier never grants authority or changes a leaf.
func nativeMemberInstallerDecodeZlibPack(ctx context.Context, raw []byte) ([]nativeMemberInstallerOriginalLeaf, error) {
	header := len(nativeMemberInstallerZlibPackMagic) + 8
	if ctx == nil || ctx.Err() != nil || len(raw) < header+6 || len(raw) > nativeMemberCustodyMaxOriginalBytes || !bytes.Equal(raw[:len(nativeMemberInstallerZlibPackMagic)], []byte(nativeMemberInstallerZlibPackMagic)) {
		return nil, errNativeMember
	}
	decodedSize := uint64(binary.BigEndian.Uint32(raw[header-8 : header-4]))
	compressedSize := uint64(binary.BigEndian.Uint32(raw[header-4 : header]))
	if decodedSize < uint64(len(nativeMemberInstallerPackMagic)+2) || decodedSize > nativeMemberInstallerDecodedPack || compressedSize != uint64(len(raw)-header) {
		return nil, errNativeMember
	}
	payload := raw[header:]
	// Preset dictionaries are not part of this closed RFC1950 format.
	if payload[1]&0x20 != 0 {
		return nil, errNativeMember
	}
	input := bytes.NewReader(payload) // io.ByteReader prevents trailing read-ahead.
	z, e := zlib.NewReader(input)
	if e != nil {
		return nil, errNativeMember
	}
	decoded, readErr := io.ReadAll(io.LimitReader(nativeMemberInstallerContextReader{ctx, z}, int64(decodedSize)+1))
	closeErr := z.Close()
	defer clear(decoded)
	if readErr != nil || closeErr != nil || ctx.Err() != nil || uint64(len(decoded)) != decodedSize || input.Len() != 0 {
		return nil, errNativeMember
	}
	return nativeMemberInstallerDecodeZlibLeaves(ctx, decoded)
}

type nativeMemberInstallerContextReader struct {
	ctx context.Context
	r   io.Reader
}

func (nativeMemberInstallerContextReader) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberInstallerContextReader) MarshalJSON() ([]byte, error) { return nil, errNativeMember }

func (r nativeMemberInstallerContextReader) Read(p []byte) (int, error) {
	if e := r.ctx.Err(); e != nil {
		return 0, e
	}
	if len(p) > 32<<10 {
		p = p[:32<<10]
	}
	return r.r.Read(p)
}

// The inner grammar is byte-for-byte v1, with an opt-in decoded pack bound.
// The v1 decoder and its 256KiB bound remain unchanged.
func nativeMemberInstallerDecodeZlibLeaves(ctx context.Context, raw []byte) ([]nativeMemberInstallerOriginalLeaf, error) {
	header := len(nativeMemberInstallerPackMagic) + 2
	if ctx == nil || ctx.Err() != nil || len(raw) < header || len(raw) > nativeMemberInstallerDecodedPack || !bytes.Equal(raw[:header-2], []byte(nativeMemberInstallerPackMagic)) {
		return nil, errNativeMember
	}
	count := int(binary.BigEndian.Uint16(raw[header-2 : header]))
	if count < 1 || count > nativeMemberInstallerMaxLogicalLeaves {
		return nil, errNativeMember
	}
	leaves := make([]nativeMemberInstallerOriginalLeaf, 0, count)
	pos, previous, ok := header, "", false
	defer func() {
		if !ok {
			for _, leaf := range leaves {
				clear(leaf.raw)
			}
		}
	}()
	for range count {
		if ctx.Err() != nil {
			return nil, errNativeMember
		}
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
		if size < 1 || size > nativeMemberCustodyMaxOriginalBytes || size > uint64(len(raw)-pos) || fields[0] <= previous || nativeMemberInstallerReservedPack(fields[0], fields[1]) {
			return nil, errNativeMember
		}
		body := raw[pos : pos+int(size)]
		pos += int(size)
		item := nativeMemberCustodyManifestItem{ID: fields[0], Kind: fields[1], BackendID: fields[2], Bytes: int64(size), SHA256: nativeMemberRawSHA(body)}
		leaves = append(leaves, nativeMemberInstallerOriginalLeaf{item: item, raw: bytes.Clone(body)})
		previous = fields[0]
	}
	if pos != len(raw) || ctx.Err() != nil {
		return nil, errNativeMember
	}
	ok = true
	return leaves, nil
}
