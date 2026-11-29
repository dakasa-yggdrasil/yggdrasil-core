package repository

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
)

const (
	nativeMemberInstallerEtcdMetadataKind = "native_placement_etcd_response_metadata_v1"
	nativeMemberInstallerEtcdHealthKind   = "native_placement_etcd_local_health_v1"
)

type nativeMemberInstallerEtcdMetadata struct {
	Schema             string   `json:"schema"`
	BackendID          string   `json:"backend_id"`
	ContextSHA256      string   `json:"context_sha256"`
	HTTPOriginalSHA256 string   `json:"http_original_sha256"`
	HeaderName         string   `json:"header_name"`
	Values             []string `json:"values"`
}

type nativeMemberInstallerEtcdMember struct {
	ID         uint64   `json:"id"`
	PeerURLs   []string `json:"peerURLs"`
	IsLearner  bool     `json:"isLearner,omitempty"`
	Name       string   `json:"name,omitempty"`
	ClientURLs []string `json:"clientURLs,omitempty"`
}

// Local loopback/process evidence is deliberately a different wire/kind from
// the mTLS HTTP original. It never invents an observed TLS leaf or credential.
type nativeMemberInstallerEtcdHealthOriginal struct {
	Schema                string    `json:"schema"`
	BackendID             string    `json:"backend_id"`
	ContextSHA256         string    `json:"context_sha256"`
	HostAssociationSHA256 string    `json:"host_association_sha256"`
	PID                   int       `json:"pid"`
	StartTicks            uint64    `json:"start_ticks"`
	NetworkNamespace      string    `json:"network_namespace"`
	ListenerInodesBefore  []string  `json:"listener_inodes_before"`
	ListenerInodesAfter   []string  `json:"listener_inodes_after"`
	Origin                string    `json:"origin"`
	Method                string    `json:"method"`
	Path                  string    `json:"path"`
	StartedAt             time.Time `json:"started_at"`
	CompletedAt           time.Time `json:"completed_at"`
	HTTPStatus            int       `json:"http_status"`
	ResponseB64URL        string    `json:"response_b64url"`
	BodyReadEOF           bool      `json:"body_read_eof"`
	BodyCloseOK           bool      `json:"body_close_ok"`
	ContextFailed         bool      `json:"context_failed"`
	TransportErrorClass   string    `json:"transport_error_class"`
}

func (nativeMemberInstallerEtcdMetadata) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberInstallerEtcdMember) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberInstallerEtcdHealthOriginal) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberInstallerEtcdMetadata) MarshalJSON() ([]byte, error) { return nil, errNativeMember }
func (nativeMemberInstallerEtcdMember) MarshalJSON() ([]byte, error)   { return nil, errNativeMember }
func (nativeMemberInstallerEtcdHealthOriginal) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}

func nativeMemberInstallerEtcdURL(raw, port string) bool {
	u, e := url.Parse(raw)
	return e == nil && u.Scheme == "https" && u.Hostname() != "" && u.Port() == port && u.User == nil && u.Opaque == "" && u.Path == "" && u.RawPath == "" && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.String() == raw
}

// Metadata is joined to the exact raw HTTP original by its private digest; an
// asserted cluster ID from another response cannot qualify this member list.
func nativeMemberInstallerVerifyEtcdMembers(rawHTTP, rawMetadata []byte, want nativeMemberInstallerHTTPExpected, now time.Time, age time.Duration) ([]nativeMemberInstallerEtcdMember, string, nativeMemberInstallerHTTPOriginal, time.Time, error) {
	fail := func() ([]nativeMemberInstallerEtcdMember, string, nativeMemberInstallerHTTPOriginal, time.Time, error) {
		return nil, "", nativeMemberInstallerHTTPOriginal{}, time.Time{}, errNativeMember
	}
	if want.Method != http.MethodGet || want.Path != "/members" || want.Principal != "etcd-peer" || want.ServerName != "127.0.0.1" {
		return fail()
	}
	o, request, body, end, e := nativeMemberInstallerVerifyHTTP(rawHTTP, want, now, age)
	defer clear(request)
	defer clear(body)
	if e != nil || o.HTTPStatus != http.StatusOK || len(body) == 0 {
		return fail()
	}
	type metadataWire nativeMemberInstallerEtcdMetadata
	var metadata metadataWire
	if nativeMemberInstallerOriginalJSON(rawMetadata, &metadata) != nil || metadata.Schema != nativeMemberInstallerEtcdMetadataKind || metadata.BackendID != want.BackendID || metadata.ContextSHA256 != want.ContextSHA256 || metadata.HTTPOriginalSHA256 != nativeMemberRawSHA(rawHTTP) || metadata.HeaderName != "X-Etcd-Cluster-ID" || len(metadata.Values) != 1 {
		return fail()
	}
	cluster, e := strconv.ParseUint(metadata.Values[0], 16, 64)
	if e != nil || cluster == 0 || strconv.FormatUint(cluster, 16) != metadata.Values[0] {
		return fail()
	}
	members, e := nativeMemberInstallerEtcdMemberList(body)
	if e != nil {
		return fail()
	}
	return members, metadata.Values[0], o, end, nil
}

func nativeMemberInstallerEtcdMemberList(body []byte) ([]nativeMemberInstallerEtcdMember, error) {
	type memberWire nativeMemberInstallerEtcdMember
	var members []memberWire
	if len(body) == 0 || len(body) > 128<<10 || capacity.DecodeNativeProbeResourceJSON(body, &members) != nil || len(members) != 1 {
		return nil, errNativeMember
	}
	canonical, e := json.Marshal(members)
	var compact bytes.Buffer
	if e != nil || json.Compact(&compact, body) != nil || !bytes.Equal(canonical, compact.Bytes()) {
		return nil, errNativeMember
	}
	m := members[0]
	if m.ID == 0 || m.IsLearner || m.Name == "" || len(m.PeerURLs) != 1 || len(m.ClientURLs) != 1 || !nativeMemberInstallerEtcdURL(m.PeerURLs[0], "2380") || !nativeMemberInstallerEtcdURL(m.ClientURLs[0], "2379") {
		return nil, errNativeMember
	}
	return []nativeMemberInstallerEtcdMember{nativeMemberInstallerEtcdMember(m)}, nil
}

func nativeMemberInstallerVerifyEtcdHealth(raw []byte, host nativeMemberInstallerHostOriginal, hostSHA, contextSHA string, now time.Time, age time.Duration) (nativeMemberInstallerEtcdHealthOriginal, time.Time, error) {
	fail := func() (nativeMemberInstallerEtcdHealthOriginal, time.Time, error) {
		return nativeMemberInstallerEtcdHealthOriginal{}, time.Time{}, errNativeMember
	}
	type wire nativeMemberInstallerEtcdHealthOriginal
	var value wire
	if nativeMemberInstallerOriginalJSON(raw, &value) != nil {
		return fail()
	}
	o := nativeMemberInstallerEtcdHealthOriginal(value)
	if !nativeMemberCustodySHA(hostSHA) || !nativeMemberCustodySHA(contextSHA) || o.Schema != nativeMemberInstallerEtcdHealthKind || o.BackendID != host.BackendID || o.ContextSHA256 != contextSHA || o.HostAssociationSHA256 != hostSHA || o.PID != host.PID || o.StartTicks != host.StartTicks || o.NetworkNamespace != host.NetworkNamespace || !nativeMemberInstallerInodes(o.ListenerInodesBefore) || !reflect.DeepEqual(o.ListenerInodesBefore, o.ListenerInodesAfter) || o.Origin != "http://127.0.0.1:2381" || o.Method != http.MethodGet || o.Path != "/health?serializable=false" || o.HTTPStatus != http.StatusOK || !o.BodyReadEOF || !o.BodyCloseOK || o.ContextFailed || o.TransportErrorClass != "" || o.StartedAt.Before(host.CompletedAt) {
		return fail()
	}
	end, e := nativeMemberInstallerInterval(o.StartedAt, o.CompletedAt, now, age)
	if e != nil {
		return fail()
	}
	body, e := nativeMemberInstallerBase64(o.ResponseB64URL, 4096)
	if e != nil {
		return fail()
	}
	defer clear(body)
	var health struct {
		Health string `json:"health"`
		Reason string `json:"reason"`
	}
	if nativeMemberInstallerOriginalJSON(body, &health) != nil || health.Health != "true" || health.Reason != "" {
		return fail()
	}
	return o, end, nil
}
