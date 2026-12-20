// Copyright (c) 2024-2026 IT Help San Diego Inc.
// Licensed under BUSL-1.1 — See LICENSE for terms.
//
// Trace measurement for the degraded-calibration Brier drift
// 0.0018 (March 2026, fresh priors) -> 0.0001 (current, volume-ratcheted).
//
// The estimator formula (ReliabilityWeightedSeverity) is UNCHANGED since before
// #102; #329 (2026-08-14) only renamed it. What moved the Brier is accumulated
// scan volume: ApplyEvidence (introduced #102, 2026-06-07) raises each
// protocol's prior Alpha by min(analysis,collection) passes clamped to
// DefaultEvidenceCap=250 and NEVER touches Beta (a one-way ratchet; the
// conjugate correction UpdatePrior has zero production callers).
//
// Because all nine expert-assigned priors have alpha+beta=100, the cap-250
// ratchet scales every (1-priorMean)^2 term by exactly (100/350)^2, so
// fresh/ratcheted Brier = (350/100)^2 = 12.25x, independent of case mix.
// Degraded Brier = (1.2/645) * sum_cases (1-priorMean_case)^2.
package icae

import "testing"

func TestDegradedBrierVolumeDependence(t *testing.T) {
	// FRESH: expert-assigned priors, no evidence — the pre-#102 / March state.
	ceFresh := NewCalibrationEngine()
	fresh := RunDegradedCalibration(ceFresh)

	// RATCHETED: every protocol driven to the evidence cap — current production.
	ceFull := NewCalibrationEngine()
	ceFull.ApplyEvidence(metricsWithLayers(4000, 4000), DefaultEvidenceCap)
	full := RunDegradedCalibration(ceFull)

	t.Logf("FRESH   (no evidence): Brier=%.6f (%s)  ECE=%.6f (%s)  preds=%d cases=%d",
		fresh.BrierScore, fresh.BrierRating, fresh.ECE, fresh.ECERating,
		fresh.TotalPredictions, fresh.TotalCases)
	t.Logf("RATCHED (cap=%d):       Brier=%.6f (%s)  ECE=%.6f (%s)  preds=%d cases=%d",
		DefaultEvidenceCap, full.BrierScore, full.BrierRating, full.ECE, full.ECERating,
		full.TotalPredictions, full.TotalCases)

	if full.BrierScore <= 0 || fresh.BrierScore <= 0 {
		t.Fatal("expected positive Brier scores on both sides")
	}
	ratio := fresh.BrierScore / full.BrierScore
	t.Logf("Brier ratio fresh/ratcheted = %.4fx   (analytic prediction: (350/100)^2 = 12.25x)", ratio)

	// The mechanism predicts exactly 12.25x regardless of case mix.
	if ratio < 12.0 || ratio > 12.5 {
		t.Errorf("expected fresh/ratcheted Brier ratio ~12.25x, measured %.4fx — mechanism model is wrong", ratio)
	}

	// Per-protocol prior climb (the ratchet), for the record.
	for _, proto := range []string{"SPF", "DANE", "DMARC", "BIMI"} {
		t.Logf("prior %s: fresh=%.6f  ratcheted=%.6f",
			proto, ceFresh.PriorMean(proto), ceFull.PriorMean(proto))
	}
}
