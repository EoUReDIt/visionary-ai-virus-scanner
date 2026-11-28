package config

import (
	"testing"
	"time"
)

func TestOutboundDue(t *testing.T) {
	now := time.Now()
	r := RiskExchange{}
	if r.OutboundDue(now) {
		t.Fatal("must be off by default")
	}
	r.OutboundMonthly = true
	if !r.OutboundDue(now) {
		t.Fatal("never run: due")
	}
	r.OutboundLastRun = now.Add(-29 * 24 * time.Hour)
	if r.OutboundDue(now) {
		t.Fatal("29 days: not yet due")
	}
	r.OutboundLastRun = now.Add(-31 * 24 * time.Hour)
	if !r.OutboundDue(now) {
		t.Fatal("31 days: due")
	}
}
