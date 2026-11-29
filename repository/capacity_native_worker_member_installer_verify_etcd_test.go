package repository

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestNativeMemberInstallerEtcdMembershipExactUint64AndOfficialOptionalFields(t *testing.T) {
	// Official peer handler shape: numeric uint64 and omitted false learner.
	body := []byte(`[{"id":18446744073709551615,"peerURLs":["https://127.0.0.1:2380"],"name":"ci-only","clientURLs":["https://127.0.0.1:2379"]}]` + "\n")
	members, e := nativeMemberInstallerEtcdMemberList(body)
	if e != nil || len(members) != 1 || members[0].ID != ^uint64(0) || members[0].IsLearner {
		t.Fatal("official integer identity or optional false field changed", e)
	}
	for _, fault := range []string{"string-id", "rounded-id", "zero-id", "duplicate-id", "escaped-id", "learner", "null-peer", "foreign-port", "userinfo", "query", "unknown", "null-list", "empty-list", "extra-member", "trailing"} {
		t.Run(fault, func(t *testing.T) {
			bad := append([]byte{}, body...)
			switch fault {
			case "string-id":
				bad = bytes.Replace(bad, []byte(`18446744073709551615`), []byte(`"18446744073709551615"`), 1)
			case "rounded-id":
				bad = bytes.Replace(bad, []byte(`18446744073709551615`), []byte(`1.8446744073709552e19`), 1)
			case "zero-id":
				bad = bytes.Replace(bad, []byte(`18446744073709551615`), []byte(`0`), 1)
			case "duplicate-id":
				bad = bytes.Replace(bad, []byte(`{"id":`), []byte(`{"id":1,"id":`), 1)
			case "escaped-id":
				bad = bytes.Replace(bad, []byte(`"id":`), []byte(`"\u0069d":`), 1)
			case "learner":
				bad = bytes.Replace(bad, []byte(`"name":`), []byte(`"isLearner":true,"name":`), 1)
			case "null-peer":
				bad = bytes.Replace(bad, []byte(`["https://127.0.0.1:2380"]`), []byte(`null`), 1)
			case "foreign-port":
				bad = bytes.Replace(bad, []byte(`:2380`), []byte(`:6443`), 1)
			case "userinfo":
				bad = bytes.Replace(bad, []byte(`https://127.0.0.1:2380`), []byte(`https://foreign@127.0.0.1:2380`), 1)
			case "query":
				bad = bytes.Replace(bad, []byte(`:2380`), []byte(`:2380?unqualified=true`), 1)
			case "unknown":
				bad = bytes.Replace(bad, []byte(`"name":`), []byte(`"unknown":true,"name":`), 1)
			case "null-list":
				bad = []byte(`null`)
			case "empty-list":
				bad = []byte(`[]`)
			case "extra-member":
				trimmed := bytes.TrimSpace(body)
				bad = append([]byte{}, trimmed[:len(trimmed)-1]...)
				bad = append(bad, ',')
				bad = append(bad, trimmed[1:]...)
			case "trailing":
				bad = append(bad, []byte(`{}`)...)
			}
			if _, e := nativeMemberInstallerEtcdMemberList(bad); e == nil {
				t.Fatal("unqualified membership body accepted")
			}
		})
	}
}

func TestNativeMemberInstallerEtcdLocalHealthNeverClaimsTLSAndJoinsActualHost(t *testing.T) {
	now := time.Date(2026, 11, 28, 18, 0, 0, 0, time.UTC)
	host := nativeMemberInstallerHostOriginal{BackendID: "ci-backend", PID: 42, StartTicks: 100, NetworkNamespace: "net:[123]", CompletedAt: now.Add(-2 * time.Second)}
	hostSHA, contextSHA := strings.Repeat("a", 64), strings.Repeat("b", 64)
	o := nativeMemberInstallerEtcdHealthOriginal{Schema: nativeMemberInstallerEtcdHealthKind, BackendID: host.BackendID, ContextSHA256: contextSHA, HostAssociationSHA256: hostSHA, PID: host.PID, StartTicks: host.StartTicks, NetworkNamespace: host.NetworkNamespace, ListenerInodesBefore: []string{"10"}, ListenerInodesAfter: []string{"10"}, Origin: "http://127.0.0.1:2381", Method: "GET", Path: "/health?serializable=false", StartedAt: now.Add(-time.Second), CompletedAt: now, HTTPStatus: 200, ResponseB64URL: base64.RawURLEncoding.EncodeToString([]byte(`{"health":"true","reason":""}`)), BodyReadEOF: true, BodyCloseOK: true}
	type wire nativeMemberInstallerEtcdHealthOriginal
	encode := func(v nativeMemberInstallerEtcdHealthOriginal) []byte {
		t.Helper()
		raw, e := json.Marshal(wire(v))
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	if got, end, e := nativeMemberInstallerVerifyEtcdHealth(encode(o), host, hostSHA, contextSHA, now, 30*time.Second); e != nil || got.PID != host.PID || !end.Equal(o.StartedAt.Add(30*time.Second)) {
		t.Fatal("local process/socket framing prerequisite", e)
	}
	if bytes.Contains(encode(o), []byte("certificate")) || bytes.Contains(encode(o), []byte("tls")) {
		t.Fatal("plain local health invented TLS fields")
	}
	for _, fault := range []string{"kind", "host-sha", "context", "pid", "start", "namespace", "listener", "duplicate-inode", "origin", "method", "path", "status", "read", "close", "cancel", "error", "before-host", "future", "stale", "slow", "false-health", "bool-health", "reason"} {
		t.Run(fault, func(t *testing.T) {
			bad := o
			switch fault {
			case "kind":
				bad.Schema = nativeMemberInstallerHTTPKind
			case "host-sha":
				bad.HostAssociationSHA256 = strings.Repeat("c", 64)
			case "context":
				bad.ContextSHA256 = strings.Repeat("c", 64)
			case "pid":
				bad.PID++
			case "start":
				bad.StartTicks++
			case "namespace":
				bad.NetworkNamespace = "net:[124]"
			case "listener":
				bad.ListenerInodesAfter = []string{"20"}
			case "duplicate-inode":
				bad.ListenerInodesBefore = []string{"10", "10"}
				bad.ListenerInodesAfter = []string{"10", "10"}
			case "origin":
				bad.Origin = "https://127.0.0.1:2379"
			case "method":
				bad.Method = "POST"
			case "path":
				bad.Path = "/members"
			case "status":
				bad.HTTPStatus = 503
			case "read":
				bad.BodyReadEOF = false
			case "close":
				bad.BodyCloseOK = false
			case "cancel":
				bad.ContextFailed = true
			case "error":
				bad.TransportErrorClass = "listener_changed"
			case "before-host":
				bad.StartedAt = host.CompletedAt.Add(-time.Nanosecond)
			case "future":
				bad.CompletedAt = now.Add(time.Nanosecond)
			case "stale":
				bad.StartedAt = now.Add(-31 * time.Second)
				bad.CompletedAt = bad.StartedAt.Add(time.Second)
			case "slow":
				bad.StartedAt = now.Add(-5*time.Second - time.Nanosecond)
			case "false-health":
				bad.ResponseB64URL = base64.RawURLEncoding.EncodeToString([]byte(`{"health":"false","reason":""}`))
			case "bool-health":
				bad.ResponseB64URL = base64.RawURLEncoding.EncodeToString([]byte(`{"health":true,"reason":""}`))
			case "reason":
				bad.ResponseB64URL = base64.RawURLEncoding.EncodeToString([]byte(`{"health":"true","reason":"unqualified"}`))
			}
			if _, _, e := nativeMemberInstallerVerifyEtcdHealth(encode(bad), host, hostSHA, contextSHA, now, 30*time.Second); e == nil {
				t.Fatal("unqualified local health became evidence")
			}
		})
	}
}
