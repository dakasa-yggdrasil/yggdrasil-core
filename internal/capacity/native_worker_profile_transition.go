package capacity

import (
	"errors"
	"strings"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

var errNativeProfileTransition = errors.New("Native profile transition unavailable")

// The feature has independent reader/writer processes and catalog tuples; it
// cannot repin the ordinary pool/member cohort as a side effect of opting in.
func ValidateNativeWorkerProfileTransitionBinding(p model.CapacityPolicySpec) error {
	b := p.NativeWorkerLifecycleBinding
	if b == nil || b.ProfileTransition == nil {
		return nil
	}
	c := b.ProfileTransition
	if c.Mode != model.CapacityNativeWorkerProfileTransitionMode || len(b.Profiles) < 2 ||
		b.RegistryWriter == nil || b.Members == nil || b.ReadinessProducer == nil || p.NativeWorkerPoolBinding == nil {
		return errNativeProfileTransition
	}
	r, w := c.Reader, c.Writer
	if !marketAdapterValid(r.Adapter) || !marketAdapterValid(w.Adapter) || r.Adapter.ManifestID == w.Adapter.ManifestID ||
		!marketID.MatchString(r.BindingName) || !marketID.MatchString(w.BindingName) ||
		!marketCommit.MatchString(r.SourceCommit) || !marketCommit.MatchString(w.SourceCommit) ||
		!ValidDigest(r.ScopeSHA256) || !ValidDigest(w.ScopeSHA256) || r.ScopeSHA256 == w.ScopeSHA256 ||
		!marketID.MatchString(w.PrincipalID) || r.MaxAgeSeconds < 1 || r.MaxAgeSeconds > b.MaxReadAgeSeconds ||
		w.MaxPermitSeconds < 1 || w.MaxPermitSeconds > 30 {
		return errNativeProfileTransition
	}
	oldIDs := map[string]bool{}
	oldTypes := map[string]bool{}
	oldPrincipals := map[string]bool{}
	add := func(a model.CapacityMarketAdapterBinding) {
		if a.ManifestID != "" {
			oldIDs[a.ManifestID] = true
		}
		if a.IntegrationTypeID != "" {
			oldTypes[a.IntegrationTypeID] = true
		}
	}
	add(p.NativeWorkerPoolBinding.Adapter)
	add(b.RegistryWriter.Adapter)
	oldPrincipals[b.RegistryWriter.PrincipalID] = true
	for _, v := range b.Profiles {
		add(v.Adapter)
	}
	for _, v := range b.PhysicalObservers {
		add(v.Adapter)
	}
	for _, v := range []*model.CapacityNativeWorkerPhaseReadBinding{b.PhaseObserver, b.AbortInventoryObserver} {
		if v != nil {
			add(v.Adapter)
		}
	}
	for _, v := range []model.CapacityNativeWorkerProbeResourceBinding{b.Members.Writer, b.Members.Reader, b.Members.AllocatorFenceReader, b.ReadinessProducer.ResourceWriter, b.ReadinessProducer.ResourceReader} {
		add(v.Adapter)
		if v.PrincipalID != "" {
			oldPrincipals[v.PrincipalID] = true
		}
	}
	if b.Network != nil {
		oldPrincipals[b.Network.Writer.PrincipalID] = true
	}
	if p.MarketBinding != nil {
		for _, v := range p.MarketBinding.Profiles {
			add(v.Adapter)
		}
	}
	for _, v := range p.NativeWorkerPoolBinding.Signals {
		oldIDs[v.Adapter.IntegrationInstanceID] = true
		oldTypes[v.Adapter.IntegrationTypeID] = true
	}
	if oldIDs[r.Adapter.ManifestID] || oldIDs[w.Adapter.ManifestID] || oldTypes[r.Adapter.IntegrationTypeID] || oldTypes[w.Adapter.IntegrationTypeID] || oldPrincipals[w.PrincipalID] {
		return errNativeProfileTransition
	}
	return nil
}

func nativeProfileTransitionLeaseText(s string) bool {
	return s != "" && len(s) <= 256 && strings.TrimSpace(s) == s && !strings.ContainsAny(s, "\x00\r\n")
}

func nativeProfileTransitionUUID(s string) bool {
	id, err := uuid.Parse(s)
	return err == nil && id != uuid.Nil && id.String() == s
}

func nativeProfileTransitionUTC(t time.Time) bool {
	return !t.IsZero() && t.Location() == time.UTC
}

// Checks a public context, never a send grant. Store authorization additionally
// joins the immutable parent/dispatch/current proof under database locks and
// uses a fresh database clock after the last lock.
func NativeWorkerProfileTransitionContextValid(p model.CapacityPolicySpec, c model.CapacityNativeWorkerProfileTransitionContext, now time.Time) error {
	if err := ValidateNativeWorkerProfileTransitionBinding(p); err != nil {
		return err
	}
	b, pool := p.NativeWorkerLifecycleBinding, p.NativeWorkerPoolBinding
	if b == nil || b.ProfileTransition == nil || b.ProfileTransition.Mode != model.CapacityNativeWorkerProfileTransitionMode ||
		pool == nil || c.Schema != model.CapacityNativeWorkerProfileTransitionContextSchema ||
		c.PermitOrigin != model.CapacityNativeWorkerProfileTransitionOrigin || !nativeProfileTransitionUUID(c.TransitionID) ||
		!nativeProfileTransitionUUID(c.PermitID) || c.TransitionID != c.Parent.TransitionID ||
		c.CoreSourceCommit != b.SourceCommit || !nativeProfileTransitionUUID(c.PolicyID) || !ValidDigest(c.PolicyChecksum) ||
		c.RealmUID != pool.RealmUID || c.RealmNamespace != pool.RegistryRef.Namespace ||
		c.PoolUID != pool.PoolUID || c.Owner != pool.Owner || c.Epoch != pool.ExpectedPoolEpoch ||
		c.Registry != pool.RegistryRef || c.RegistryResourceVersion == "" || !ValidDigest(c.RegistrySHA256) ||
		!ValidDigest(c.PoolEvidenceSHA256) || !nativeProfileTransitionUTC(c.NotAfter) ||
		!c.NotAfter.After(now) || c.NotAfter.After(c.Parent.ControllerClaim.LeaseExpiresAt) ||
		c.NotAfter.After(now.Add(time.Duration(b.ProfileTransition.Writer.MaxPermitSeconds)*time.Second)) {
		return errNativeProfileTransition
	}
	w := b.ProfileTransition.Writer
	if c.Actor.Adapter != w.Adapter || c.Actor.BindingName != w.BindingName ||
		c.Actor.SourceCommit != w.SourceCommit || c.Actor.ScopeSHA256 != w.ScopeSHA256 ||
		c.Actor.Capability != "ensure_native_worker_pool" {
		return errNativeProfileTransition
	}
	from, to := false, false
	for _, profile := range b.Profiles {
		from = from || profile.Profile == c.FromProfile
		to = to || profile.Profile == c.ToProfile
	}
	if !from || !to || c.FromProfile == c.ToProfile || c.Phase != "empty" && c.Phase != "migration" {
		return errNativeProfileTransition
	}
	parent, original, claim := c.Parent, c.Parent.OriginalPrepare, c.Parent.ControllerClaim
	if parent.Schema != model.CapacityNativeWorkerProfileTransitionParentSchema ||
		original.IntentGeneration < 1 || original.IntentFencingToken < 1 ||
		!nativeProfileTransitionLeaseText(original.LeaseOwner) || !nativeProfileTransitionUUID(original.LeaseExecutorID) ||
		!nativeProfileTransitionUTC(original.LeaseExpiresAt) ||
		!nativeProfileTransitionUUID(original.WorkflowID) || !ValidDigest(original.WorkflowChecksum) ||
		!nativeProfileTransitionUUID(original.DispatchJobID) || !nativeProfileTransitionUUID(original.DispatchRunID) ||
		original.DispatchFencingToken < 1 || !ValidDigest(original.DispatchEnvelopeSHA256) || !ValidDigest(original.DecisionSHA256) ||
		claim.ControllerGeneration < 1 || claim.ControllerFencingToken < 1 ||
		!nativeProfileTransitionLeaseText(claim.LeaseOwner) || !nativeProfileTransitionUUID(claim.LeaseExecutorID) ||
		!nativeProfileTransitionUTC(claim.LeaseExpiresAt) || !claim.LeaseExpiresAt.After(now) ||
		!nativeProfileTransitionUUID(claim.WorkflowID) || !ValidDigest(claim.WorkflowChecksum) ||
		!nativeProfileTransitionUUID(claim.DispatchJobID) || !nativeProfileTransitionUUID(claim.DispatchRunID) ||
		claim.DispatchFencingToken < 1 || !ValidDigest(claim.DispatchEnvelopeSHA256) {
		return errNativeProfileTransition
	}
	return nil
}
