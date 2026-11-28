package repository

import (
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"time"
)

type nativeMemberInstallerOriginalValue struct {
	kind, backend string
	raw           []byte
	used          bool
}

// This private map is derived only from the checked signed reply. Consumers
// must interpret every expected original once and finish with no unused item.
// Neither extracting this set nor recording its clocks constructs authority.
type nativeMemberInstallerOriginalSet struct {
	values                 map[string]*nativeMemberInstallerOriginalValue
	index                  nativeMemberCustodyIndex
	projection             nativeMemberCustodyProjection
	now, observedAt, until time.Time
	closed                 *atomic.Bool
}

func (nativeMemberInstallerOriginalValue) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberInstallerOriginalValue) MarshalJSON() ([]byte, error) { return nil, errNativeMember }
func (nativeMemberInstallerOriginalSet) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberInstallerOriginalSet) MarshalJSON() ([]byte, error) { return nil, errNativeMember }

func nativeMemberInstallerOriginals(v nativeMemberVerifiedCustody, encoding string, now time.Time) (*nativeMemberInstallerOriginalSet, error) {
	if v.state == nil || v.state.mu == nil || encoding != nativeMemberInstallerPackMode || !nativeMemberRevisionUTC(now) {
		return nil, errNativeMember
	}
	v.state.mu.RLock()
	defer v.state.mu.RUnlock()
	r := v.state.reply
	if v.state.closed || !r.Index.ValidUntil.After(now) || len(r.Index.Originals) != len(r.Originals) || len(r.Originals) < 1 || len(r.Originals) > nativeMemberCustodyMaxOriginals {
		return nil, errNativeMember
	}
	out := &nativeMemberInstallerOriginalSet{values: map[string]*nativeMemberInstallerOriginalValue{}, index: r.Index, projection: r.Projection, now: now, until: r.Index.ValidUntil, closed: &atomic.Bool{}}
	out.index.Originals = append([]nativeMemberCustodyManifestItem(nil), r.Index.Originals...)
	out.projection.Objects = append(out.projection.Objects[:0:0], r.Projection.Objects...)
	out.projection.Enforcement = append(out.projection.Enforcement[:0:0], r.Projection.Enforcement...)
	out.projection.LegacyControllers = append(out.projection.LegacyControllers[:0:0], r.Projection.LegacyControllers...)
	for i := range out.projection.LegacyControllers {
		out.projection.LegacyControllers[i].LivePodUIDs = append([]string{}, r.Projection.LegacyControllers[i].LivePodUIDs...)
	}
	ok := false
	defer func() {
		if !ok {
			out.close()
		}
	}()
	logicalBytes, packCount := 0, 0
	add := func(item nativeMemberCustodyManifestItem, raw []byte) error {
		if len(out.values) >= nativeMemberInstallerMaxLogicalLeaves || out.values[item.ID] != nil || strings.HasPrefix(item.ID, "packed/") || item.Kind == nativeMemberInstallerPackKind || !nativeMemberCustodyASCII(item.ID) || !nativeMemberCustodyASCII(item.Kind) || !nativeMemberCustodyASCII(item.BackendID) || len(raw) == 0 || int64(len(raw)) != item.Bytes || nativeMemberRawSHA(raw) != item.SHA256 {
			return errNativeMember
		}
		logicalBytes += len(raw)
		if logicalBytes > nativeMemberCustodyMaxTotalBytes {
			return errNativeMember
		}
		out.values[item.ID] = &nativeMemberInstallerOriginalValue{kind: item.Kind, backend: item.BackendID, raw: raw}
		return nil
	}
	for i, item := range r.Index.Originals {
		original := r.Originals[i]
		if original.ID != item.ID || out.values[item.ID] != nil {
			return nil, errNativeMember
		}
		raw, e := nativeMemberInstallerBase64(original.BytesB64URL, nativeMemberCustodyMaxOriginalBytes)
		if e != nil || len(raw) == 0 || int64(len(raw)) != item.Bytes || nativeMemberRawSHA(raw) != item.SHA256 {
			clear(raw)
			return nil, errNativeMember
		}
		if item.Kind != nativeMemberInstallerPackKind {
			if add(item, raw) != nil {
				clear(raw)
				return nil, errNativeMember
			}
			continue
		}
		if item.ID != fmt.Sprintf("packed/%03d", packCount) || item.BackendID != "installer-local" {
			clear(raw)
			return nil, errNativeMember
		}
		packCount++
		leaves, e := nativeMemberInstallerDecodePack(raw)
		clear(raw)
		if e != nil {
			return nil, e
		}
		for _, leaf := range leaves {
			if add(leaf.item, leaf.raw) != nil {
				for _, remaining := range leaves {
					clear(remaining.raw)
				}
				return nil, errNativeMember
			}
		}
	}
	ok = true
	return out, nil
}

func (s *nativeMemberInstallerOriginalSet) close() {
	if s != nil && s.closed != nil && s.closed.CompareAndSwap(false, true) {
		for _, v := range s.values {
			clear(v.raw)
			v.raw = nil
		}
		s.values = nil
		s.index = nativeMemberCustodyIndex{}
		s.projection = nativeMemberCustodyProjection{}
	}
}

func (s *nativeMemberInstallerOriginalSet) take(id, kind, backend string) ([]byte, error) {
	if s == nil || s.closed == nil || s.closed.Load() || s.values == nil {
		return nil, errNativeMember
	}
	v := s.values[id]
	if v == nil || v.used || v.kind != kind || v.backend != backend || len(v.raw) == 0 {
		return nil, errNativeMember
	}
	v.used = true
	return v.raw, nil
}

func (s *nativeMemberInstallerOriginalSet) includeClock(completed, until time.Time) error {
	if s == nil || s.closed == nil || s.closed.Load() || s.values == nil || !nativeMemberRevisionUTC(completed) || !nativeMemberRevisionUTC(until) || completed.After(s.now) || !until.After(s.now) {
		return errNativeMember
	}
	if completed.After(s.observedAt) {
		s.observedAt = completed
	}
	s.until = nativeMemberMin(s.until, until)
	return nil
}

func (s *nativeMemberInstallerOriginalSet) exhausted() bool {
	if s == nil || s.closed == nil || s.closed.Load() || s.values == nil || len(s.values) == 0 {
		return false
	}
	for _, v := range s.values {
		if !v.used {
			return false
		}
	}
	return true
}
