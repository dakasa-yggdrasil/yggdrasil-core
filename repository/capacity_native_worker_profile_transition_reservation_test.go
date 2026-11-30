package repository

import (
	"reflect"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

func TestNativeProfileTransitionRevalidatesOwnReservationWithoutFreeingForeignDebt(t *testing.T) {
	quota := model.CapacityMarketQuotaReservation{Provider: "aws", Region: "us-east-1", Scope: "account-vcpu", Dimension: "vcpu", Amount: 4}
	foreign := quota
	foreign.Amount = 7
	own := model.CapacityMarketReservation{Schema: capacity.CapacityMarketMode, Profile: "aws-worker", Provider: "aws", Region: "us-east-1", Currency: "USD", BudgetScope: "native-workers", Units: 1, CostMicros: 300, HorizonSeconds: 3600, QuoteEvidenceSHA256: "old-independent-quote", ObservedAt: time.Now().UTC(), Quotas: []model.CapacityMarketQuotaReservation{quota}}
	ledger := capacity.MarketLedgerObservation{Complete: true, BudgetScope: own.BudgetScope, ReservedCostMicros: 800, QuotaReservations: []model.CapacityMarketQuotaReservation{foreign, quota}, UnknownQuotaScopes: []capacity.MarketQuotaUnknownScope{{Provider: "hetzner", Region: "hel1", Scope: "project", Dimension: "servers"}}}
	before := append([]model.CapacityMarketQuotaReservation{}, ledger.QuotaReservations...)
	got, err := nativeProfileLedgerWithoutOriginalReservation(ledger, &own)
	if err != nil || got.ReservedCostMicros != 500 || !reflect.DeepEqual(got.QuotaReservations, []model.CapacityMarketQuotaReservation{foreign}) ||
		!reflect.DeepEqual(got.UnknownQuotaScopes, ledger.UnknownQuotaScopes) || !reflect.DeepEqual(ledger.QuotaReservations, before) {
		t.Fatal("owned revalidation changed a foreign or UNKNOWN charge", err)
	}
	current := own
	current.ObservedAt = current.ObservedAt.Add(time.Second)
	current.QuoteEvidenceSHA256 = "new-independent-quote"
	if !nativeProfileReservationCovered(own, current) {
		t.Fatal("independent quote clocks cannot require physical equality")
	}
	for _, change := range []func(*model.CapacityMarketReservation){
		func(r *model.CapacityMarketReservation) { r.CostMicros++ },
		func(r *model.CapacityMarketReservation) { r.Units++ },
		func(r *model.CapacityMarketReservation) {
			r.Quotas = append([]model.CapacityMarketQuotaReservation{}, r.Quotas...)
			r.Quotas[0].Amount++
		},
		func(r *model.CapacityMarketReservation) { r.Currency = "EUR" },
		func(r *model.CapacityMarketReservation) { r.Quotas = nil },
	} {
		bad := current
		change(&bad)
		if nativeProfileReservationCovered(own, bad) {
			t.Fatal("fresh quote exceeded an original reserved dimension")
		}
	}
	missing := ledger
	missing.QuotaReservations = []model.CapacityMarketQuotaReservation{foreign}
	if _, err = nativeProfileLedgerWithoutOriginalReservation(missing, &own); err == nil {
		t.Fatal("unmatched quota cannot become free")
	}
	unknown := ledger
	unknown.UnknownReservations = true
	if _, err = nativeProfileLedgerWithoutOriginalReservation(unknown, &own); err == nil {
		t.Fatal("UNKNOWN debt cannot become an allocation budget")
	}
}
