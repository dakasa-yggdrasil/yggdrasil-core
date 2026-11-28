package repository

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"k8s.io/apimachinery/pkg/util/validation"
)

// Kubernetes bodies are extensible, unlike every private envelope. Duplicate
// keys, invalid UTF-8/escaping and trailing values remain invalid, and numbers
// retain their exact lexical representation before public canonical hashing.
func nativeMemberInstallerAPIJSON(raw []byte, out any, closed bool) error {
	if len(raw) == 0 || len(raw) > 128<<10 || !utf8.Valid(raw) || !json.Valid(raw) {
		return errNativeMember
	}
	trimmed := bytes.TrimSpace(raw)
	if end, e := nativeMemberCustodySpan(trimmed, 0); e != nil || end != len(trimmed) {
		return errNativeMember
	}
	var framed json.RawMessage
	if capacity.DecodeNativeProbeResourceJSON(raw, &framed) != nil {
		return errNativeMember
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if closed {
		d.DisallowUnknownFields()
	}
	if d.Decode(out) != nil {
		return errNativeMember
	}
	if _, e := d.Token(); e != io.EOF {
		return errNativeMember
	}
	return nil
}
func nativeMemberInstallerMap(v any) map[string]any { m, _ := v.(map[string]any); return m }
func nativeMemberInstallerString(v any) string      { s, _ := v.(string); return s }

func nativeMemberInstallerObjectPath(api, kind, namespace, name string) (string, error) {
	if len(validation.IsDNS1123Subdomain(name)) != 0 || len(name) > 253 || namespace != "" && (len(validation.IsDNS1123Label(namespace)) != 0 || len(namespace) > 63) {
		return "", errNativeMember
	}
	paths := map[string]string{
		"v1/Node": "/api/v1/nodes", "v1/Pod": "/api/v1/namespaces/%s/pods", "v1/ConfigMap": "/api/v1/namespaces/%s/configmaps",
		"apps/v1/Deployment": "/apis/apps/v1/namespaces/%s/deployments", "apps/v1/ReplicaSet": "/apis/apps/v1/namespaces/%s/replicasets",
		"admissionregistration.k8s.io/v1/ValidatingAdmissionPolicy":        "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies",
		"admissionregistration.k8s.io/v1/ValidatingAdmissionPolicyBinding": "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings",
		"scheduling.k8s.io/v1/PriorityClass":                               "/apis/scheduling.k8s.io/v1/priorityclasses",
		"rbac.authorization.k8s.io/v1/Role":                                "/apis/rbac.authorization.k8s.io/v1/namespaces/%s/roles", "rbac.authorization.k8s.io/v1/RoleBinding": "/apis/rbac.authorization.k8s.io/v1/namespaces/%s/rolebindings",
		"rbac.authorization.k8s.io/v1/ClusterRole": "/apis/rbac.authorization.k8s.io/v1/clusterroles", "rbac.authorization.k8s.io/v1/ClusterRoleBinding": "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
	}
	path, ok := paths[api+"/"+kind]
	if !ok || strings.Contains(path, "%s") != (namespace != "") {
		return "", errNativeMember
	}
	if namespace != "" {
		path = fmt.Sprintf(path, namespace)
	}
	return path + "/" + name, nil
}
