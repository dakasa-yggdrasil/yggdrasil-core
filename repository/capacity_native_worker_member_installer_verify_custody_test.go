package repository

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Exact existing System/Kubernetes Node-crypto golden; no new fixture is minted.
// Generated once by Node.js node:crypto Ed25519, never by the product codec.
// Seed 000102...1f and every body/identity below are non-operational CI data.
const custodyGoldenPublicKey = "A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg"
const custodyGoldenProjectionSHA = "ff10314c57c2079a8142bdd82db88e8cb7129b42b466e2e873ba8580b3e96cac"
const custodyGoldenIndexSHA = "9bd7c04f716580d6f307608d35f9a16c0fa3826683104d1a22d40b21b496de0f"
const custodyGoldenSigningSHA = "4202adb8fef228c26fbc1aa6be4846403577dfbf31b5c094b86f969cc271240b"
const custodyGoldenReplySHA = "facc158f307c59e47d61a9a5aff21a72ac5b0cefd1fd694bd4c363351e58b8e5"
const custodyGoldenReply = `{"schema":"native_placement_custody_reply_v1","index":{"schema":"native_placement_custody_index_v1","descriptor_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","context_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","epoch":7,"scope_sha256":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","projection_sha256":"ff10314c57c2079a8142bdd82db88e8cb7129b42b466e2e873ba8580b3e96cac","observed_at":"2026-11-28T14:00:00Z","valid_until":"2026-11-28T14:00:20Z","originals":[{"id":"01-original","kind":"ci_opaque_original","backend_id":"ci-backend","bytes":24,"sha256":"3dfa0bc6d44c6f4d4e9785ecf0cb30561f0abb9bdd018df11cecfc713bffc70b"},{"id":"02-original","kind":"ci_opaque_original","backend_id":"ci-backend","bytes":3,"sha256":"d5ab2522c6f6fba4d7a9bf55ecb991f7291b3000927d99d2e1863cb3827d975c"}]},"signature":"vpRyhrtVsT7bYhDtmZAbBGgeRU-0nQNmmozkyWEAt4KVHzD_OdDZFZLtDK_TNYSTqb7AsFAQYv51mqqGLyaWDw","projection":{"objects":[{"api_version":"admissionregistration.k8s.io/v1","kind":"ValidatingAdmissionPolicy","namespace":"","name":"ci-fence","uid":"00000001-0000-4000-8000-000000000000","resource_version":"ci-opaque-rv","generation":1,"public_content_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"enforcement":[{"api_server_id":"ci-backend","policy_uid":"00000001-0000-4000-8000-000000000000","parameter_uid":"","parameter_resource_version":"","operation":"CREATE","subject_name":"ci-subject","principal":"ci-denied","observed_at":"2026-11-28T14:00:00Z","http_status":403,"reason":"CI fixture \u003cheld\u003e\u0026\u2028only"}],"legacy_controllers":[{"identity":{"api_version":"apps/v1","kind":"Deployment","namespace":"ci","name":"ci-legacy","uid":"00000002-0000-4000-8000-000000000000","resource_version":"ci-controller-rv","generation":1,"observed_generation":1},"desired_replicas":1,"ready_replicas":1,"live_pod_uids":["ci-live-pod"],"exposed_calls_unresolved":1}],"observed_at":"2026-11-28T14:00:00Z"},"originals":[{"id":"01-original","bytes_b64url":"Q0ktUFJJVkFURS1PUklHSU5BTC1vbmUK"},{"id":"02-original","bytes_b64url":"-__v"}]}`

func custodyFixture(t *testing.T) (nativeMemberCustodyReply, nativeMemberCustodyExpected) {
	t.Helper()
	var r nativeMemberCustodyReply
	if e := json.Unmarshal([]byte(custodyGoldenReply), &r); e != nil {
		t.Fatal(e)
	}
	w := nativeMemberCustodyExpected{DescriptorSHA256: strings.Repeat("b", 64), ContextSHA256: strings.Repeat("c", 64), Epoch: 7, ScopeSHA256: strings.Repeat("d", 64), ProjectionSHA256: custodyGoldenProjectionSHA, PublicKey: custodyGoldenPublicKey, Now: time.Date(2026, 11, 28, 14, 0, 5, 0, time.UTC), MaxAge: 30 * time.Second}
	return r, w
}

func custodyCIKey() ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	return ed25519.NewKeyFromSeed(seed)
}

// Used only for adversarial independently signed variants. The unmodified
// golden and all expected canonical hashes/signature came from Node crypto.
func custodySign(t *testing.T, r nativeMemberCustodyReply) []byte {
	t.Helper()
	b, e := nativeMemberCustodyIndexSigningBytes(r.Index)
	if e != nil {
		t.Fatal(e)
	}
	r.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(custodyCIKey(), b))
	raw, e := r.MarshalPrivateJSON()
	if e != nil {
		t.Fatal(e)
	}
	return raw
}

func custodyReproject(t *testing.T, r *nativeMemberCustodyReply, w *nativeMemberCustodyExpected) {
	t.Helper()
	hash, e := nativeMemberCustodyProjectionSHA(r.Projection)
	if e != nil {
		t.Fatal(e)
	}
	r.Index.ProjectionSHA256, w.ProjectionSHA256 = hash, hash
}

func TestNativeMemberInstallerCustodyIndependentGoldenAndTypedWireOrder(t *testing.T) {
	r, w := custodyFixture(t)
	if nativeMemberRawSHA([]byte(custodyGoldenReply)) != custodyGoldenReplySHA {
		t.Fatal("independent reply fixture changed")
	}
	projection, e := r.Projection.MarshalPrivateJSON()
	if e != nil || nativeMemberRawSHA(projection) != custodyGoldenProjectionSHA {
		t.Fatal("Projection field order/escaping differs from independent generator")
	}
	index, e := r.Index.MarshalPrivateJSON()
	if e != nil || nativeMemberRawSHA(index) != custodyGoldenIndexSHA {
		t.Fatal("Index/manifest order differs from independent generator")
	}
	signing, e := nativeMemberCustodyIndexSigningBytes(r.Index)
	if e != nil || nativeMemberRawSHA(signing) != custodyGoldenSigningSHA || !bytes.HasPrefix(signing, []byte("native-placement-custody-v1\x00")) {
		t.Fatal("signature domain/NUL/typed JSON differs from independent generator")
	}
	private, e := r.MarshalPrivateJSON()
	if e != nil || !bytes.Equal(private, []byte(custodyGoldenReply)) {
		t.Fatal("Reply/original field order or raw-base64url string ABI changed")
	}
	h, e := nativeMemberVerifyCustody([]byte(custodyGoldenReply), w)
	if e != nil {
		t.Fatal("independent Ed25519 golden refused", e)
	}
	defer h.Close()
	body, e := h.privateOriginal("02-original")
	if e != nil || !bytes.Equal(body, []byte{0xfb, 0xff, 0xef}) {
		t.Fatal("opaque binary original was normalized or decoded as standard base64")
	}
	clear(body)
	// Received JSON order/whitespace is not signature/hash material. The
	// private System journal may impose stronger canonical-byte persistence.
	var shuffled map[string]any
	if json.Unmarshal([]byte(custodyGoldenReply), &shuffled) != nil {
		t.Fatal("fixture")
	}
	pretty, _ := json.MarshalIndent(shuffled, "", "  ")
	copy, e := nativeMemberVerifyCustody(pretty, w)
	if e != nil {
		t.Fatal("equivalent wire order/whitespace changed typed signature/hash", e)
	}
	copy.Close()
}

func TestNativeMemberInstallerCustodyRejectsStrictFramingAndAliases(t *testing.T) {
	_, w := custodyFixture(t)
	faults := map[string]func([]byte) []byte{
		"duplicate-root": func(b []byte) []byte {
			return bytes.Replace(b, []byte(`{"schema":`), []byte(`{"schema":"native_placement_custody_reply_v1","schema":`), 1)
		},
		"unknown-root": func(b []byte) []byte {
			return bytes.Replace(b, []byte(`{"schema":`), []byte(`{"extra":true,"schema":`), 1)
		},
		"case-alias":      func(b []byte) []byte { return bytes.Replace(b, []byte(`"index":`), []byte(`"Index":`), 1) },
		"escaped-alias":   func(b []byte) []byte { return bytes.Replace(b, []byte(`"index":`), []byte(`"\u0069ndex":`), 1) },
		"unicode-alias":   func(b []byte) []byte { return bytes.Replace(b, []byte(`"index":`), []byte(`"ındex":`), 1) },
		"duplicate-index": func(b []byte) []byte { return bytes.Replace(b, []byte(`"epoch":7`), []byte(`"epoch":7,"epoch":7`), 1) },
		"unknown-nested": func(b []byte) []byte {
			return bytes.Replace(b, []byte(`"generation":1`), []byte(`"generation":1,"unknown":0`), 1)
		},
		"projection-extra-schema": func(b []byte) []byte {
			return bytes.Replace(b, []byte(`"projection":{"objects":`), []byte(`"projection":{"schema":"future","objects":`), 1)
		},
		"missing-required": func(b []byte) []byte { return bytes.Replace(b, []byte(`"resource_version":"ci-opaque-rv",`), nil, 1) },
		"primitive-null":   func(b []byte) []byte { return bytes.Replace(b, []byte(`"epoch":7`), []byte(`"epoch":null`), 1) },
		"nested-null": func(b []byte) []byte {
			return bytes.Replace(b, []byte(`"generation":1`), []byte(`"generation":null`), 1)
		},
		"array-null": func(b []byte) []byte {
			return bytes.Replace(b, []byte(`"live_pod_uids":["ci-live-pod"]`), []byte(`"live_pod_uids":null`), 1)
		},
		"null-reply":    func([]byte) []byte { return []byte(`null`) },
		"exponent-int":  func(b []byte) []byte { return bytes.Replace(b, []byte(`"epoch":7`), []byte(`"epoch":7e0`), 1) },
		"offset-time":   func(b []byte) []byte { return bytes.ReplaceAll(b, []byte(`14:00:00Z`), []byte(`14:00:00+00:00`)) },
		"fraction-time": func(b []byte) []byte { return bytes.ReplaceAll(b, []byte(`14:00:00Z`), []byte(`14:00:00.000Z`)) },
		"null-time": func(b []byte) []byte {
			return bytes.Replace(b, []byte(`"observed_at":"2026-11-28T14:00:00Z"`), []byte(`"observed_at":null`), 1)
		},
		"bad-utf8":        func(b []byte) []byte { return bytes.Replace(b, []byte(`CI fixture`), []byte{0xff}, 1) },
		"lone-surrogate":  func(b []byte) []byte { return bytes.Replace(b, []byte(`CI fixture`), []byte(`\ud800`), 1) },
		"standard-base64": func(b []byte) []byte { return bytes.Replace(b, []byte(`-__v`), []byte(`+//v`), 1) },
		"padded-base64":   func(b []byte) []byte { return bytes.Replace(b, []byte(`-__v`), []byte(`-__v=`), 1) },
		"original-key-alias": func(b []byte) []byte {
			return bytes.Replace(b, []byte(`"bytes_b64url":`), []byte(`"Bytes_B64URL":`), 1)
		},
		"trailing": func(b []byte) []byte { return append(b, []byte(` {}`)...) },
	}
	for name, corrupt := range faults {
		t.Run(name, func(t *testing.T) {
			bad := corrupt([]byte(custodyGoldenReply))
			if bytes.Equal(bad, []byte(custodyGoldenReply)) {
				t.Fatal("negative did not alter independent fixture")
			}
			if h, e := nativeMemberVerifyCustody(bad, w); e == nil || h.state != nil {
				t.Fatal("malformed framing became verified custody")
			}
		})
	}
}

func TestNativeMemberInstallerCustodySignedTupleClockAndExactOriginalSet(t *testing.T) {
	for _, fault := range []string{"index-schema", "reply-schema", "descriptor", "context", "epoch", "scope", "projection-pin", "zero-descriptor", "zero-context", "zero-scope", "zero-projection", "projection-content", "objects-null", "enforcement-null", "controllers-null", "live-pods-null", "observed-join", "future-observed", "stale", "expired", "excess-validity", "manifest-sha", "manifest-zero-sha", "last-original-hash", "body-sha", "body-length", "empty-original", "body-unused-bits", "body-order", "manifest-order", "duplicate-id", "missing-original", "extra-original", "zero-originals", "id-whitespace", "id-control", "id-unicode", "id-length", "kind-empty", "backend-empty", "domain", "key", "key-padding", "key-unused-bits", "signature-padding", "signature-bits", "signature-unused-bits", "max-age-zero", "max-age-large", "clock-zero", "clock-offset"} {
		t.Run(fault, func(t *testing.T) {
			r, w := custodyFixture(t)
			switch fault {
			case "index-schema":
				r.Index.Schema = "other_index"
			case "reply-schema":
				r.Schema = "other_reply"
			case "descriptor":
				r.Index.DescriptorSHA256 = strings.Repeat("e", 64)
			case "context":
				r.Index.ContextSHA256 = strings.Repeat("e", 64)
			case "epoch":
				r.Index.Epoch++
			case "scope":
				r.Index.ScopeSHA256 = strings.Repeat("e", 64)
			case "projection-pin":
				r.Index.ProjectionSHA256 = strings.Repeat("e", 64)
			case "zero-descriptor":
				r.Index.DescriptorSHA256, w.DescriptorSHA256 = strings.Repeat("0", 64), strings.Repeat("0", 64)
			case "zero-context":
				r.Index.ContextSHA256, w.ContextSHA256 = strings.Repeat("0", 64), strings.Repeat("0", 64)
			case "zero-scope":
				r.Index.ScopeSHA256, w.ScopeSHA256 = strings.Repeat("0", 64), strings.Repeat("0", 64)
			case "zero-projection":
				r.Index.ProjectionSHA256, w.ProjectionSHA256 = strings.Repeat("0", 64), strings.Repeat("0", 64)
			case "projection-content":
				r.Projection.Objects[0].ResourceVersion = "other-rv"
			case "objects-null", "enforcement-null", "controllers-null", "live-pods-null":
				switch fault {
				case "objects-null":
					r.Projection.Objects = nil
				case "enforcement-null":
					r.Projection.Enforcement = nil
				case "controllers-null":
					r.Projection.LegacyControllers = nil
				case "live-pods-null":
					r.Projection.LegacyControllers[0].LivePodUIDs = nil
				}
				custodyReproject(t, &r, &w)
			case "observed-join":
				r.Projection.ObservedAt = r.Projection.ObservedAt.Add(-time.Second)
				custodyReproject(t, &r, &w)
			case "future-observed":
				r.Index.ObservedAt, r.Projection.ObservedAt = w.Now.Add(time.Second), w.Now.Add(time.Second)
				custodyReproject(t, &r, &w)
			case "stale":
				r.Index.ObservedAt, r.Projection.ObservedAt = w.Now.Add(-31*time.Second), w.Now.Add(-31*time.Second)
				custodyReproject(t, &r, &w)
			case "expired":
				r.Index.ValidUntil = w.Now
			case "excess-validity":
				r.Index.ValidUntil = r.Index.ObservedAt.Add(w.MaxAge + time.Nanosecond)
			case "manifest-sha":
				r.Index.Originals[0].SHA256 = strings.Repeat("e", 64)
			case "manifest-zero-sha":
				r.Index.Originals[0].SHA256 = strings.Repeat("0", 64)
			case "last-original-hash":
				r.Index.Originals[len(r.Index.Originals)-1].SHA256 = strings.Repeat("e", 64)
			case "body-sha":
				body, _ := base64.RawURLEncoding.DecodeString(r.Originals[0].BytesB64URL)
				body[0] ^= 1
				r.Originals[0].BytesB64URL = base64.RawURLEncoding.EncodeToString(body)
			case "body-length":
				r.Index.Originals[0].Bytes++
			case "empty-original":
				r.Index.Originals[0].Bytes, r.Index.Originals[0].SHA256 = 0, nativeMemberRawSHA(nil)
				r.Originals[0].BytesB64URL = ""
			case "body-unused-bits":
				r.Index.Originals[1].Bytes = 1
				r.Index.Originals[1].SHA256 = nativeMemberRawSHA([]byte{0xfb})
				r.Originals[1].BytesB64URL = "-x" // -w is the canonical encoding of fb.
			case "body-order":
				r.Originals[0], r.Originals[1] = r.Originals[1], r.Originals[0]
			case "manifest-order":
				r.Index.Originals[0], r.Index.Originals[1] = r.Index.Originals[1], r.Index.Originals[0]
			case "duplicate-id":
				r.Index.Originals[1].ID, r.Originals[1].ID = r.Index.Originals[0].ID, r.Originals[0].ID
			case "missing-original":
				r.Originals = r.Originals[:1]
			case "extra-original":
				r.Originals = append(r.Originals, nativeMemberCustodyOriginal{ID: "03-extra", BytesB64URL: ""})
			case "zero-originals":
				r.Index.Originals, r.Originals = []nativeMemberCustodyManifestItem{}, []nativeMemberCustodyOriginal{}
			case "id-whitespace", "id-control", "id-unicode", "id-length":
				bad := map[string]string{"id-whitespace": "01 space", "id-control": "01\x00control", "id-unicode": "01-é", "id-length": strings.Repeat("a", 129)}[fault]
				r.Index.Originals[0].ID, r.Originals[0].ID = bad, bad
			case "kind-empty":
				r.Index.Originals[0].Kind = ""
			case "backend-empty":
				r.Index.Originals[0].BackendID = ""
			case "key":
				w.PublicKey = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{4}, 32))
			case "key-padding":
				w.PublicKey += "="
			case "key-unused-bits":
				w.PublicKey = w.PublicKey[:len(w.PublicKey)-1] + "h" // Golden ends in g.
			case "max-age-zero":
				w.MaxAge = 0
			case "max-age-large":
				w.MaxAge = 30*time.Second + time.Nanosecond
			case "clock-zero":
				w.Now = time.Time{}
			case "clock-offset":
				w.Now = w.Now.In(time.FixedZone("offset", 3600))
			}
			raw := custodySign(t, r)
			if fault == "domain" {
				b, _ := r.Index.MarshalPrivateJSON()
				r.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(custodyCIKey(), append([]byte("native-placement-custody-v1"), b...)))
				raw, _ = r.MarshalPrivateJSON()
			}
			if fault == "signature-padding" {
				r.Signature += "="
				raw, _ = r.MarshalPrivateJSON()
			}
			if fault == "signature-unused-bits" {
				r.Signature = r.Signature[:len(r.Signature)-1] + "x" // Golden ends in w.
				raw, _ = r.MarshalPrivateJSON()
			}
			if fault == "signature-bits" {
				sig, _ := base64.RawURLEncoding.DecodeString(r.Signature)
				sig[0] ^= 1
				r.Signature = base64.RawURLEncoding.EncodeToString(sig)
				raw, _ = r.MarshalPrivateJSON()
			}
			if h, e := nativeMemberVerifyCustody(raw, w); e == nil || h.state != nil {
				t.Fatal("invalid signed tuple/clock/original set became verified custody")
			}
		})
	}
}

func TestNativeMemberInstallerCustodyPrivateCopiesAndNoAuthority(t *testing.T) {
	r, w := custodyFixture(t)
	h, e := nativeMemberVerifyCustody([]byte(custodyGoldenReply), w)
	if e != nil {
		t.Fatal(e)
	}
	copy := h
	carriers := []any{r, r.Index, r.Projection, r.Index.Originals[0], r.Originals[0], w, h, h.state, *h.state, []nativeMemberCustodyOriginal{r.Originals[0]}}
	for _, value := range carriers {
		normalJSON, e := json.Marshal(value)
		if e != nil {
			t.Fatal(e)
		}
		normal := fmt.Sprintf("%v %+v %#v %s", value, value, value, normalJSON)
		for _, private := range []string{r.Signature, r.Originals[0].BytesB64URL, r.Index.Originals[0].SHA256, "CI-PRIVATE-ORIGINAL"} {
			if strings.Contains(normal, private) {
				t.Fatal("normal carrier representation leaked private custody")
			}
		}
	}
	p, e := h.safeProjection()
	if e != nil || p.LegacyControllers[0].ExposedCallsUnresolved != 1 {
		t.Fatal("framing verifier invented quiescence or lost source facts")
	}
	p.Objects[0].UID, p.Enforcement[0].Principal, p.LegacyControllers[0].LivePodUIDs[0] = "changed", "changed", "changed"
	unchanged, _ := copy.safeProjection()
	if unchanged.Objects[0].UID == "changed" || unchanged.Enforcement[0].Principal == "changed" || unchanged.LegacyControllers[0].LivePodUIDs[0] == "changed" {
		t.Fatal("safe projection aliases private state")
	}
	body, _ := h.privateOriginal("01-original")
	body[0] ^= 1
	next, _ := copy.privateOriginal("01-original")
	if bytes.Equal(body, next) {
		t.Fatal("explicit original reads share mutable storage")
	}
	clear(body)
	clear(next)
	if _, e := h.privateOriginal("latest"); e == nil {
		t.Fatal("unbound latest original lookup succeeded")
	}
	if e := copy.Close(); e != nil {
		t.Fatal(e)
	}
	if _, e := h.safeProjection(); e == nil {
		t.Fatal("copied handle retained projection after shared Close")
	}
	if _, e := h.privateOriginal("01-original"); e == nil {
		t.Fatal("copied handle retained private original after shared Close")
	}
	if _, e := h.MarshalPrivateJSON(); e == nil {
		t.Fatal("closed handle serialized custody")
	}
	r.Projection.Objects, r.Projection.Enforcement, r.Projection.LegacyControllers = r.Projection.Objects[:0], r.Projection.Enforcement[:0], r.Projection.LegacyControllers[:0]
	custodyReproject(t, &r, &w)
	empty, e := nativeMemberVerifyCustody(custodySign(t, r), w)
	if e != nil {
		t.Fatal("non-null empty projection arrays are allowed as framing only", e)
	}
	empty.Close()
	if (&nativeMemberCurrentAuthorityState{}).usable() {
		t.Fatal("custody framing created an authority owner")
	}
}

func custodySizedFixture(t *testing.T, count, size int) (nativeMemberCustodyReply, nativeMemberCustodyExpected) {
	t.Helper()
	r, w := custodyFixture(t)
	b := bytes.Repeat([]byte{0xfb}, size)
	s, hash := base64.RawURLEncoding.EncodeToString(b), nativeMemberRawSHA(b)
	r.Index.Originals, r.Originals = []nativeMemberCustodyManifestItem{}, []nativeMemberCustodyOriginal{}
	for i := 0; i < count; i++ {
		id := fmt.Sprintf("%03d-original", i)
		r.Index.Originals = append(r.Index.Originals, nativeMemberCustodyManifestItem{ID: id, Kind: "ci_opaque_original", BackendID: "ci-backend", Bytes: int64(size), SHA256: hash})
		r.Originals = append(r.Originals, nativeMemberCustodyOriginal{ID: id, BytesB64URL: s})
	}
	return r, w
}

func TestNativeMemberInstallerCustodyBoundsBeforeBodyDecode(t *testing.T) {
	for _, bound := range []struct {
		name        string
		count, size int
	}{{"min-original", 1, 1}, {"one-max-original", 1, 256 << 10}, {"max-total-over-legacy-json-bound", 32, 256 << 10}, {"max-count", 128, 1}} {
		t.Run(bound.name, func(t *testing.T) {
			r, w := custodySizedFixture(t, bound.count, bound.size)
			h, e := nativeMemberVerifyCustody(custodySign(t, r), w)
			if e != nil {
				t.Fatal("inclusive V2 limit refused", e)
			}
			h.Close()
		})
	}
	for _, bound := range []struct {
		name        string
		count, size int
	}{{"original-over", 1, (256 << 10) + 1}, {"total-over", 33, 256 << 10}, {"count-over", 129, 1}} {
		t.Run(bound.name, func(t *testing.T) {
			r, w := custodySizedFixture(t, bound.count, bound.size)
			if h, e := nativeMemberVerifyCustody(custodySign(t, r), w); e == nil || h.state != nil {
				t.Fatal("over-bound original reached verified custody")
			}
		})
	}
	_, w := custodyFixture(t)
	var wire map[string]json.RawMessage
	_ = json.Unmarshal([]byte(custodyGoldenReply), &wire)
	index := wire["index"]
	for _, extra := range []int{0, 1} {
		padded := append([]byte{'{'}, bytes.Repeat([]byte{' '}, nativeMemberCustodyMaxIndexBytes-len(index)+extra)...)
		padded = append(padded, index[1:]...)
		raw := bytes.Replace([]byte(custodyGoldenReply), index, padded, 1)
		h, e := nativeMemberVerifyCustody(raw, w)
		if extra == 0 && e != nil || extra == 1 && e == nil {
			t.Fatal("raw index byte boundary not enforced independently of typed hash")
		}
		h.Close()
	}
	for _, extra := range []int{0, 1} {
		raw := append([]byte(custodyGoldenReply), bytes.Repeat([]byte{' '}, nativeMemberCustodyMaxReplyBytes-len(custodyGoldenReply)+extra)...)
		h, e := nativeMemberVerifyCustody(raw, w)
		if extra == 0 && e != nil || extra == 1 && e == nil {
			t.Fatal("reply input byte boundary not enforced before parsing")
		}
		h.Close()
	}
}
