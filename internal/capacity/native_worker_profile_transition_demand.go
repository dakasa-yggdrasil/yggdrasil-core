package capacity

import (
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

// Shared signal semantics without disguising a mixed pool as an ordinary
// allocation snapshot. A valid range alone never authorizes a transition:
// target/decision, complete workload pressure, market and child history are
// separately rechecked by the protected Store at its final database clock.
func NativeWorkerProfileTransitionDemandValid(p model.CapacityPolicySpec, evidence []model.CapacityEvidence, now time.Time) error {
	if ValidateNativeWorkerProfileTransitionBinding(p) != nil || p.NativeWorkerLifecycleBinding == nil || p.NativeWorkerLifecycleBinding.ProfileTransition == nil ||
		p.NativeWorkerPoolBinding == nil || len(p.Signals) == 0 || evidence == nil || len(evidence) != len(p.Signals) {
		return errNativeProfileTransition
	}
	byName := map[string]model.CapacityEvidence{}
	for _, e := range evidence {
		if _, ok := byName[e.Name]; ok {
			return errNativeProfileTransition
		}
		byName[e.Name] = e
	}
	for _, rule := range p.Signals {
		e, ok := byName[rule.Name]
		if !ok || !e.RequireData || !e.Matched || e.DataState != "present" || e.Value == nil || !finite(*e.Value) ||
			e.SourceIdentity != rule.SourceIdentity || e.Unit != rule.Unit || e.Samples < p.MinSamples || !e.CoverageComplete ||
			e.MaxGapSeconds < 0 || e.MaxGapSeconds > p.MaxSampleGapSeconds || !fresh(e.SourceSampledAt, now, p.MaxEvidenceAgeSeconds) ||
			!fresh(e.WindowEnd, now, p.MaxEvidenceAgeSeconds) || e.WindowStart.IsZero() || e.WindowStart.After(e.WindowEnd) ||
			e.SourceSampledAt.Before(e.WindowStart) || e.SourceSampledAt.After(e.WindowEnd.Add(5*time.Second)) ||
			e.RangeMin == nil || e.RangeMax == nil || !finite(*e.RangeMin) || !finite(*e.RangeMax) ||
			*e.RangeMin > *e.Value || *e.RangeMax < *e.Value || *e.RangeMin > *e.RangeMax {
			return errNativeProfileTransition
		}
	}
	return nil
}
