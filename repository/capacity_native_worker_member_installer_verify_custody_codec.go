package repository

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

func nativeMemberCustodyProjectionSHA(p nativeMemberCustodyProjection) (string, error) {
	raw, e := p.MarshalPrivateJSON()
	if e != nil || len(raw) > nativeMemberCustodyMaxReplyBytes {
		return "", errNativeMember
	}
	return nativeMemberRawSHA(raw), nil
}

func nativeMemberCustodyIndexSigningBytes(i nativeMemberCustodyIndex) ([]byte, error) {
	raw, e := i.MarshalPrivateJSON()
	if e != nil || len(raw) > nativeMemberCustodyMaxIndexBytes {
		return nil, errNativeMember
	}
	return append([]byte(nativeMemberCustodyDomain), raw...), nil
}

func nativeMemberCustodyASCII(v string) bool {
	if len(v) < 1 || len(v) > 128 {
		return false
	}
	for _, c := range []byte(v) {
		if c < 33 || c > 126 {
			return false
		}
	}
	return true
}

// A protected pin must name real content; the all-zero placeholder is not a
// qualified digest. Keep this stricter rule private to the new custody codec.
func nativeMemberCustodySHA(v string) bool {
	return nativeReadinessSHA(v) && v != strings.Repeat("0", 64)
}

func nativeMemberCustodyRawURL(s string, size int) ([]byte, error) {
	if len(s) != base64.RawURLEncoding.EncodedLen(size) {
		return nil, errNativeMember
	}
	b, e := base64.RawURLEncoding.Strict().DecodeString(s)
	if e != nil || len(b) != size || base64.RawURLEncoding.EncodeToString(b) != s {
		clear(b)
		return nil, errNativeMember
	}
	return b, nil
}

// Scan spans without copying value bodies. This preflight bounds the reply,
// signed index, counts, each encoded original and total decoded bytes before
// allocating DTO/base64 bodies. The input is already one UTF-8 JSON value.
func nativeMemberCustodyStringEnd(raw []byte, start int) (int, error) {
	if start >= len(raw) || raw[start] != '"' {
		return 0, errNativeMember
	}
	for i := start + 1; i < len(raw); {
		if raw[i] == '"' {
			return i + 1, nil
		}
		if raw[i] != '\\' {
			i++
			continue
		}
		if i+1 >= len(raw) {
			return 0, errNativeMember
		}
		if raw[i+1] != 'u' {
			i += 2
			continue
		}
		if i+6 > len(raw) {
			return 0, errNativeMember
		}
		u, e := strconv.ParseUint(string(raw[i+2:i+6]), 16, 16)
		if e != nil || u >= 0xdc00 && u <= 0xdfff {
			return 0, errNativeMember
		}
		if u >= 0xd800 && u <= 0xdbff {
			if i+12 > len(raw) || raw[i+6] != '\\' || raw[i+7] != 'u' {
				return 0, errNativeMember
			}
			low, e := strconv.ParseUint(string(raw[i+8:i+12]), 16, 16)
			if e != nil || low < 0xdc00 || low > 0xdfff {
				return 0, errNativeMember
			}
			i += 12
		} else {
			i += 6
		}
	}
	return 0, errNativeMember
}

func nativeMemberCustodySpace(raw []byte, i int) int {
	for i < len(raw) && (raw[i] == ' ' || raw[i] == '\n' || raw[i] == '\r' || raw[i] == '\t') {
		i++
	}
	return i
}

func nativeMemberCustodySpan(raw []byte, start int) (int, error) {
	if start >= len(raw) {
		return 0, errNativeMember
	}
	if raw[start] == '"' {
		return nativeMemberCustodyStringEnd(raw, start)
	}
	if raw[start] != '{' && raw[start] != '[' {
		i := start
		for i < len(raw) && !bytes.ContainsRune([]byte(",]} \n\r\t"), rune(raw[i])) {
			i++
		}
		if i == start {
			return 0, errNativeMember
		}
		return i, nil
	}
	depth := 0
	for i := start; i < len(raw); i++ {
		switch raw[i] {
		case '"':
			end, e := nativeMemberCustodyStringEnd(raw, i)
			if e != nil {
				return 0, e
			}
			i = end - 1
		case '{', '[':
			depth++
			if depth > 48 {
				return 0, errNativeMember
			}
		case '}', ']':
			depth--
			if depth == 0 {
				return i + 1, nil
			}
		}
	}
	return 0, errNativeMember
}

func nativeMemberCustodyFields(raw []byte, max int) (map[string][]byte, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) < 2 || raw[0] != '{' || raw[len(raw)-1] != '}' {
		return nil, errNativeMember
	}
	out := map[string][]byte{}
	for i := nativeMemberCustodySpace(raw, 1); i < len(raw)-1; {
		end, e := nativeMemberCustodyStringEnd(raw, i)
		if e != nil || end-i > 128 || bytes.ContainsRune(raw[i:end], '\\') {
			return nil, errNativeMember
		}
		key := string(raw[i+1 : end-1])
		if _, exists := out[key]; exists || len(out) >= max {
			return nil, errNativeMember
		}
		i = nativeMemberCustodySpace(raw, end)
		if i >= len(raw) || raw[i] != ':' {
			return nil, errNativeMember
		}
		i = nativeMemberCustodySpace(raw, i+1)
		end, e = nativeMemberCustodySpan(raw, i)
		if e != nil {
			return nil, e
		}
		out[key] = raw[i:end]
		i = nativeMemberCustodySpace(raw, end)
		if i == len(raw)-1 {
			break
		}
		if i >= len(raw) || raw[i] != ',' {
			return nil, errNativeMember
		}
		i = nativeMemberCustodySpace(raw, i+1)
	}
	return out, nil
}

func nativeMemberCustodyArray(raw []byte, max int, item func(int, []byte) error) (int, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) < 2 || raw[0] != '[' || raw[len(raw)-1] != ']' {
		return 0, errNativeMember
	}
	n := 0
	for i := nativeMemberCustodySpace(raw, 1); i < len(raw)-1; {
		if n >= max {
			return 0, errNativeMember
		}
		end, e := nativeMemberCustodySpan(raw, i)
		if e != nil || item(n, raw[i:end]) != nil {
			return 0, errNativeMember
		}
		n++
		i = nativeMemberCustodySpace(raw, end)
		if i == len(raw)-1 {
			break
		}
		if i >= len(raw) || raw[i] != ',' {
			return 0, errNativeMember
		}
		i = nativeMemberCustodySpace(raw, i+1)
	}
	return n, nil
}

func nativeMemberCustodyLabel(raw []byte) (string, error) {
	var v string
	if len(raw) > 6*128+2 || json.Unmarshal(raw, &v) != nil || !nativeMemberCustodyASCII(v) {
		return "", errNativeMember
	}
	return v, nil
}

func nativeMemberCustodyPreflight(raw []byte) (map[string][]byte, error) {
	if len(raw) == 0 || len(raw) > nativeMemberCustodyMaxReplyBytes || !utf8.Valid(raw) || !json.Valid(raw) {
		return nil, errNativeMember
	}
	f, e := nativeMemberCustodyFields(raw, 5)
	if e != nil || len(f) != 5 || len(f["index"]) > nativeMemberCustodyMaxIndexBytes || len(f["signature"]) != 88 {
		return nil, errNativeMember
	}
	index, e := nativeMemberCustodyFields(f["index"], 9)
	if e != nil || len(index) != 9 {
		return nil, errNativeMember
	}
	ids, sizes := []string{}, []int{}
	total := int64(0)
	n, e := nativeMemberCustodyArray(index["originals"], nativeMemberCustodyMaxOriginals, func(_ int, raw []byte) error {
		m, e := nativeMemberCustodyFields(raw, 5)
		if e != nil || len(m) != 5 {
			return errNativeMember
		}
		id, e := nativeMemberCustodyLabel(m["id"])
		if e != nil || len(ids) > 0 && ids[len(ids)-1] >= id {
			return errNativeMember
		}
		if _, e := nativeMemberCustodyLabel(m["kind"]); e != nil {
			return e
		}
		if _, e := nativeMemberCustodyLabel(m["backend_id"]); e != nil {
			return e
		}
		var digest string
		if len(m["sha256"]) > 6*64+2 || json.Unmarshal(m["sha256"], &digest) != nil || !nativeMemberCustodySHA(digest) {
			return errNativeMember
		}
		size, e := strconv.ParseInt(string(m["bytes"]), 10, 64)
		if e != nil || size < 1 || size > nativeMemberCustodyMaxOriginalBytes {
			return errNativeMember
		}
		total += size
		if total > nativeMemberCustodyMaxTotalBytes {
			return errNativeMember
		}
		ids, sizes = append(ids, id), append(sizes, int(size))
		return nil
	})
	if e != nil || n == 0 {
		return nil, errNativeMember
	}
	n, e = nativeMemberCustodyArray(f["originals"], nativeMemberCustodyMaxOriginals, func(i int, raw []byte) error {
		m, e := nativeMemberCustodyFields(raw, 2)
		if e != nil || len(m) != 2 || i >= len(ids) {
			return errNativeMember
		}
		id, e := nativeMemberCustodyLabel(m["id"])
		b64 := m["bytes_b64url"]
		if e != nil || id != ids[i] || len(b64) != base64.RawURLEncoding.EncodedLen(sizes[i])+2 || len(b64) < 2 || b64[0] != '"' || b64[len(b64)-1] != '"' {
			return errNativeMember
		}
		for _, c := range b64[1 : len(b64)-1] {
			if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return errNativeMember
			}
		}
		return nil
	})
	if e != nil || n != len(ids) {
		return nil, errNativeMember
	}
	return f, nil
}

// Exact tags, required fields and non-null typed leaves, at every depth.
// Escaped key aliases are refused. Typed UTC dates are never normalized.
func nativeMemberCustodyShape(raw []byte, t reflect.Type) error {
	raw = bytes.TrimSpace(raw)
	if bytes.Equal(raw, []byte("null")) {
		return errNativeMember
	}
	if t == reflect.TypeOf(time.Time{}) {
		var s string
		if len(raw) > 32 || json.Unmarshal(raw, &s) != nil {
			return errNativeMember
		}
		v, e := time.Parse(time.RFC3339Nano, s)
		if e != nil || v.UTC().Format(time.RFC3339Nano) != s {
			return errNativeMember
		}
		return nil
	}
	switch t.Kind() {
	case reflect.Struct:
		f, e := nativeMemberCustodyFields(raw, t.NumField())
		if e != nil || len(f) != t.NumField() {
			return errNativeMember
		}
		for i := 0; i < t.NumField(); i++ {
			field := t.Field(i)
			name := strings.Split(field.Tag.Get("json"), ",")[0]
			value, ok := f[name]
			if !ok || nativeMemberCustodyShape(value, field.Type) != nil {
				return errNativeMember
			}
		}
	case reflect.Slice:
		_, e := nativeMemberCustodyArray(raw, nativeMemberCustodyMaxReplyBytes, func(_ int, b []byte) error { return nativeMemberCustodyShape(b, t.Elem()) })
		return e
	}
	return nil
}

func nativeMemberCustodyDecode(raw []byte, out any) error {
	if nativeMemberCustodyShape(raw, reflect.TypeOf(out).Elem()) != nil || json.Unmarshal(raw, out) != nil {
		return errNativeMember
	}
	return nil
}

func nativeMemberVerifyCustody(raw []byte, want nativeMemberCustodyExpected) (nativeMemberVerifiedCustody, error) {
	var zero nativeMemberVerifiedCustody
	if !nativeMemberCustodySHA(want.DescriptorSHA256) || !nativeMemberCustodySHA(want.ContextSHA256) || !nativeMemberCustodySHA(want.ScopeSHA256) || !nativeMemberCustodySHA(want.ProjectionSHA256) || want.Epoch < 1 || want.Now.IsZero() || want.Now.Location() != time.UTC || want.MaxAge <= 0 || want.MaxAge > nativeMemberCustodyMaxAge {
		return zero, errNativeMember
	}
	pub, e := nativeMemberCustodyRawURL(want.PublicKey, ed25519.PublicKeySize)
	if e != nil {
		return zero, errNativeMember
	}
	f, e := nativeMemberCustodyPreflight(raw)
	if e != nil {
		return zero, errNativeMember
	}
	var r nativeMemberCustodyReply
	if nativeMemberCustodyDecode(f["schema"], &r.Schema) != nil || r.Schema != nativeMemberCustodyReplySchema || nativeMemberCustodyDecode(f["index"], &r.Index) != nil || nativeMemberCustodyDecode(f["signature"], &r.Signature) != nil {
		return zero, errNativeMember
	}
	i := r.Index
	if i.Schema != nativeMemberCustodyIndexSchema || i.DescriptorSHA256 != want.DescriptorSHA256 || i.ContextSHA256 != want.ContextSHA256 || i.Epoch != want.Epoch || i.ScopeSHA256 != want.ScopeSHA256 || i.ProjectionSHA256 != want.ProjectionSHA256 || i.ObservedAt.IsZero() || i.ObservedAt.After(want.Now) || want.Now.Sub(i.ObservedAt) > want.MaxAge || !i.ValidUntil.After(want.Now) || i.ValidUntil.After(i.ObservedAt.Add(want.MaxAge)) {
		return zero, errNativeMember
	}
	sig, e := nativeMemberCustodyRawURL(r.Signature, ed25519.SignatureSize)
	if e != nil {
		return zero, errNativeMember
	}
	signed, e := nativeMemberCustodyIndexSigningBytes(i)
	if e != nil || !ed25519.Verify(ed25519.PublicKey(pub), signed, sig) {
		return zero, errNativeMember
	}
	if nativeMemberCustodyDecode(f["projection"], &r.Projection) != nil || !r.Projection.ObservedAt.Equal(i.ObservedAt) {
		return zero, errNativeMember
	}
	hash, e := nativeMemberCustodyProjectionSHA(r.Projection)
	if e != nil || hash != want.ProjectionSHA256 {
		return zero, errNativeMember
	}
	r.Originals = make([]nativeMemberCustodyOriginal, 0, len(i.Originals))
	_, e = nativeMemberCustodyArray(f["originals"], nativeMemberCustodyMaxOriginals, func(n int, raw []byte) error {
		var original nativeMemberCustodyOriginal
		if nativeMemberCustodyDecode(raw, &original) != nil {
			return errNativeMember
		}
		manifest := i.Originals[n]
		b, e := nativeMemberCustodyRawURL(original.BytesB64URL, int(manifest.Bytes))
		if e != nil {
			return e
		}
		hash := nativeMemberRawSHA(b)
		clear(b)
		if !nativeMemberCustodySHA(manifest.SHA256) || hash != manifest.SHA256 {
			return errNativeMember
		}
		r.Originals = append(r.Originals, original)
		return nil
	})
	if e != nil {
		return zero, errNativeMember
	}
	return nativeMemberVerifiedCustody{state: &nativeMemberCustodyState{mu: &sync.RWMutex{}, reply: r}}, nil
}

// Explicit private access returns a caller-owned decoded copy. No raw body or
// its digest is added to the safe projection or a normal representation.
func (v nativeMemberVerifiedCustody) privateOriginal(id string) ([]byte, error) {
	if v.state == nil || v.state.mu == nil {
		return nil, errNativeMember
	}
	v.state.mu.RLock()
	defer v.state.mu.RUnlock()
	if v.state.closed {
		return nil, errNativeMember
	}
	for i, o := range v.state.reply.Originals {
		if o.ID == id {
			return nativeMemberCustodyRawURL(o.BytesB64URL, int(v.state.reply.Index.Originals[i].Bytes))
		}
	}
	return nil, errNativeMember
}
