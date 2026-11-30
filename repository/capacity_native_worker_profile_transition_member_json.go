package repository

import (
	"bytes"
	"encoding/json"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

func (v *nativeProfileRetirementParent) UnmarshalJSON(raw []byte) error {
	type wire nativeProfileRetirementParent
	var own wire
	if model.DecodeNativeWorkerProfileTransitionPrivateJSON(raw, &own) != nil || own.Schema != nativeProfileRetirementParentSchema {
		return errNativeMember
	}
	*v = nativeProfileRetirementParent(own)
	return nil
}

// Existing private124 fields keep their decoder. Only the new omission-only
// members gain closed presence: explicit null, missing nested members and
// malformed UTC cannot masquerade as the absent legacy branch.
func (v *nativeMemberPlanIdentity) UnmarshalJSON(raw []byte) error {
	type wire nativeMemberPlanIdentity
	var own wire
	if capacity.DecodeNativeWorkerMemberJournalJSON(raw, &own) != nil {
		return errNativeMember
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return errNativeMember
	}
	if value, present := fields["profile_parent"]; present && bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
		return errNativeMember
	}
	if _, present := fields["profile_parent"]; present {
		if _, err := nativeMemberCustodyFields(raw, 32); err != nil {
			return errNativeMember
		}
	}
	*v = nativeMemberPlanIdentity(own)
	return nil
}

func (v *nativeMemberRecord) UnmarshalJSON(raw []byte) error {
	type wire nativeMemberRecord
	var own wire
	if capacity.DecodeNativeWorkerMemberJournalJSON(raw, &own) != nil {
		return errNativeMember
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return errNativeMember
	}
	if value, present := fields["profile_claim"]; present {
		if _, err := nativeMemberCustodyFields(raw, 32); err != nil {
			return errNativeMember
		}
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) ||
			model.DecodeNativeWorkerProfileTransitionPrivateJSON(value, own.ProfileClaim) != nil {
			return errNativeMember
		}
	}
	*v = nativeMemberRecord(own)
	return nil
}
