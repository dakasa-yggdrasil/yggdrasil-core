package repository

import (
	"bytes"
	"testing"
	"time"
)

func TestNativeMemberInstallerCutConsumesExactSignedOriginalsAndRetainsOriginalClocks(t *testing.T) {
	reply, want := custodyFixture(t)
	verified, e := nativeMemberVerifyCustody([]byte(custodyGoldenReply), want)
	if e != nil {
		t.Fatal(e)
	}
	defer verified.Close()
	set, e := nativeMemberInstallerOriginals(verified, nativeMemberInstallerPackMode, want.Now)
	if e != nil {
		t.Fatal(e)
	}
	defer set.close()
	if set.exhausted() || len(set.values) != len(reply.Index.Originals) || set.projection.LegacyControllers[0].ExposedCallsUnresolved != 1 {
		t.Fatal("set extraction omitted an original or qualified unresolved legacy exposure")
	}
	first := reply.Index.Originals[0]
	if _, e = set.take(first.ID, first.Kind+"-foreign", first.BackendID); e == nil || set.values[first.ID].used {
		t.Fatal("foreign kind consumed the signed original")
	}
	if _, e = set.take(first.ID, first.Kind, first.BackendID+"-foreign"); e == nil || set.values[first.ID].used {
		t.Fatal("foreign backend consumed the signed original")
	}
	if _, e = set.take("unknown-original", first.Kind, first.BackendID); e == nil {
		t.Fatal("unmanifested original was synthesized")
	}
	for _, m := range reply.Index.Originals {
		raw, e := set.take(m.ID, m.Kind, m.BackendID)
		if e != nil || int64(len(raw)) != m.Bytes || nativeMemberRawSHA(raw) != m.SHA256 {
			t.Fatal("typed selection did not preserve the exact signed bytes", e)
		}
		if _, e = set.take(m.ID, m.Kind, m.BackendID); e == nil {
			t.Fatal("one original was interpreted twice as independent evidence")
		}
	}
	if !set.exhausted() {
		t.Fatal("complete exact interpretation left an unused original")
	}
	completed, end := want.Now.Add(-time.Second), want.Now.Add(2*time.Second)
	if set.includeClock(completed, end) != nil || set.includeClock(want.Now.Add(-2*time.Second), want.Now.Add(time.Second)) != nil || !set.observedAt.Equal(completed) || !set.until.Equal(want.Now.Add(time.Second)) || !set.index.ObservedAt.Equal(reply.Index.ObservedAt) {
		t.Fatal("aggregation renewed the Index or failed max actual completion/min lifetime")
	}
	if set.includeClock(want.Now.Add(time.Second), end) == nil || set.includeClock(completed, want.Now) == nil {
		t.Fatal("future original or expired lifetime entered the cut")
	}
	set.projection.LegacyControllers[0].LivePodUIDs = append(set.projection.LegacyControllers[0].LivePodUIDs, "changed-private-copy")
	projection, e := verified.safeProjection()
	if e != nil || len(projection.LegacyControllers[0].LivePodUIDs) == len(set.projection.LegacyControllers[0].LivePodUIDs) {
		t.Fatal("working projection aliases the retained signed custody handle")
	}
	copied := *set
	retained := set.values[first.ID].raw
	set.close()
	if !bytes.Equal(retained, make([]byte, len(retained))) || copied.exhausted() || copied.includeClock(completed, end) == nil {
		t.Fatal("a copied private set survived shared close or retained its owned raw bytes")
	}
	if _, e = copied.take(first.ID, first.Kind, first.BackendID); e == nil {
		t.Fatal("copied private set read an original after shared close")
	}
	if _, e = nativeMemberInstallerOriginals(verified, nativeMemberInstallerPackMode, reply.Index.ValidUntil); e == nil {
		t.Fatal("expired custody was reopened by assigning a new interpretation clock")
	}
}
