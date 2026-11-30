package repository

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

// A borrowed Go read closure only; this fixture neither opens a database nor
// constructs CurrentAuthority, a grant or a provider/SDK client.
func TestNativeMemberRetirementLoanValueDiagnosticsSharePrivateLifetime(t *testing.T) {
	type privateContextKey struct{}
	privateValue := "PRIVATE-BORROWED-RETIREMENT-CONTEXT"
	parent := context.WithValue(t.Context(), privateContextKey{}, privateValue)
	db := new(sql.DB) // identity only; never opened or used for I/O
	owner := CapacityStore{DB: db, ExecutorID: uuid.NewString(), WorkflowID: uuid.New(), OriginalRunID: uuid.New()}
	st := &nativeMemberStoreState{workers: CapacityNativeWorkerStore{Capacity: CapacityStore{DB: db}}}
	calls := 0
	loan, err := st.lendRetirement(parent, owner, func(context.Context) (model.CapacityAssessment, error) {
		calls++
		return model.CapacityAssessment{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		joined, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), time.Second)
		defer cancel()
		if err := st.releaseRetirement(joined, loan); err != nil {
			t.Error("private loan fixture did not join", err)
		}
	})
	stateValue := *loan.state
	stateCopy := stateValue
	copyLoan := nativeMemberRetirementLoan{state: &stateCopy}
	for _, carrier := range []any{loan, &loan, loan.state, stateValue, &stateValue, stateCopy, &stateCopy, nativeMemberRetirementLoanState{},
		struct {
			Private nativeMemberRetirementLoanState
		}{stateCopy}, []nativeMemberRetirementLoanState{stateCopy}} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%+d", "%f", "%e", "%g", "%b", "%o", "%U", "%c", "%t", "%02.2f"} {
			for _, rendered := range []string{fmt.Sprintf(format, carrier), fmt.Errorf("private diagnostic: "+format, carrier).Error()} {
				for _, secret := range []string{privateValue, owner.ExecutorID, owner.WorkflowID.String(), owner.OriginalRunID.String()} {
					if strings.Contains(rendered, secret) {
						t.Fatal("supported diagnostic exposed borrowed state")
					}
				}
			}
		}
		if raw, e := json.Marshal(carrier); e == nil || bytes.Contains(raw, []byte(privateValue)) {
			t.Fatal("ordinary JSON exposed borrowed state")
		}
	}
	if calls != 0 {
		t.Fatal("diagnostics invoked the borrowed observation callback")
	}
	callback := context.WithValue(t.Context(), privateContextKey{}, "UNTRUSTED-CALLBACK-CONTEXT")
	child, actual, _, done, err := loan.enter(callback)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { done() }()
	if child.Value(privateContextKey{}) != privateValue || actual.OriginalRunID != owner.OriginalRunID {
		t.Fatal("borrowed original invocation changed")
	}
	copyLoan.stop()
	select {
	case <-child.Done():
	default:
		t.Fatal("copied state did not cancel the shared borrower")
	}
	alreadyCancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if copyLoan.join(alreadyCancelled) == nil {
		t.Fatal("active borrower was reported joined")
	}
	// Joining must become possible only after the exact borrower returns.
	done()
	done = func() {}
	if err = loan.join(t.Context()); err != nil {
		t.Fatal("copied state did not share its idle transition", err)
	}
	if _, _, _, _, err = loan.enter(t.Context()); err == nil {
		t.Fatal("copied stop reopened the original loan")
	}
	if _, _, _, _, err = copyLoan.enter(t.Context()); err == nil {
		t.Fatal("copied stopped state reopened")
	}
}
