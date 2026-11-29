package repository

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

func nativeMemberInstallerInteger(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case json.Number:
		i, e := n.Int64()
		return i, e == nil
	}
	return 0, false
}

// Every control is interpreted, but only the twelve Source-marked 403 denials
// enter safe Enforcement. An integral HTTP error alone is never a guard fact.
func nativeMemberInstallerVerifyCanary(raw []byte, test nativeMemberInstallerCanaryCase, request nativeMemberInstallerCanaryRequest, want nativeMemberInstallerHTTPExpected, policy, parameter model.CapacityNativeWorkerFenceObject, fixture nativeMemberInstallerCanaryFixture, now time.Time, age time.Duration) (*model.CapacityNativeWorkerFenceEnforcement, time.Time, time.Time, error) {
	zero := func() (*model.CapacityNativeWorkerFenceEnforcement, time.Time, time.Time, error) {
		return nil, time.Time{}, time.Time{}, errNativeMember
	}
	rule, e := nativeMemberInstallerCanaryRecipeSpecification(test.RecipeID)
	if e != nil || test.ExpectedHTTPStatus != rule.HTTPStatus || request.Method != want.Method || request.Target != want.Path || policy.Kind != "ValidatingAdmissionPolicy" || policy.Name != "dakasa-native-placement-"+rule.PolicySuffix || !nativeMemberRevisionUUID(policy.UID) || parameter.Kind != "ConfigMap" || !nativeMemberRevisionUUID(parameter.UID) || parameter.ResourceVersion == "" || fixture.ID != test.FixtureID {
		return zero()
	}
	o, actual, body, end, e := nativeMemberInstallerVerifyHTTP(raw, want, now, age)
	defer clear(actual)
	defer clear(body)
	if e != nil || o.HTTPStatus != test.ExpectedHTTPStatus || !bytes.Equal(actual, request.Body) {
		return zero()
	}
	var response map[string]any
	if nativeMemberInstallerAPIJSON(body, &response, false) != nil {
		return zero()
	}
	if test.ExpectedHTTPStatus == http.StatusForbidden {
		code, ok := nativeMemberInstallerInteger(response["code"])
		message := nativeMemberInstallerString(response["message"])
		if test.ExpectedReason == "" || response["apiVersion"] != "v1" || response["kind"] != "Status" || response["status"] != "Failure" || response["reason"] != "Forbidden" || !ok || code != 403 || strings.Count(message, test.ExpectedReason) != 1 || !strings.Contains(message, policy.Name) || !strings.Contains(message, "denied") {
			return zero()
		}
		return &model.CapacityNativeWorkerFenceEnforcement{APIServerID: want.BackendID, PolicyUID: policy.UID, ParameterUID: parameter.UID, ParameterResourceVersion: parameter.ResourceVersion, Operation: rule.Operation, SubjectName: fixture.Name, Principal: want.Principal, ObservedAt: o.CompletedAt, HTTPStatus: http.StatusForbidden, Reason: test.ExpectedReason}, o.CompletedAt, end, nil
	}
	if test.ExpectedReason != "" || o.HTTPStatus != 200 && o.HTTPStatus != 201 {
		return zero()
	}
	if response["kind"] == "Status" {
		if response["apiVersion"] != "v1" || response["status"] != "Success" {
			return zero()
		}
	} else {
		meta := nativeMemberInstallerMap(response["metadata"])
		name := fixture.Name
		if test.RecipeID == "pod_member_create_allow" {
			name += "-dry"
		}
		if response["apiVersion"] != "v1" || response["kind"] != fixture.Kind || meta["name"] != name || nativeMemberInstallerString(meta["namespace"]) != fixture.Namespace || !nativeMemberRevisionUUID(nativeMemberInstallerString(meta["uid"])) || test.RecipeID != "pod_member_create_allow" && meta["uid"] != fixture.UID {
			return zero()
		}
	}
	return nil, o.CompletedAt, end, nil
}
