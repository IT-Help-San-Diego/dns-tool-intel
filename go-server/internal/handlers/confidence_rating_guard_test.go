// Copyright (c) 2024-2026 IT Help San Diego Inc.
// Licensed under BUSL-1.1 — See LICENSE for terms.

package handlers

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestConfidenceTemplateNoRatingColumn guards against re-introduction of the
// true-by-construction per-protocol rating on /confidence.
//
// Background (calibration honesty fix, PR #584): on an all-pass corpus the
// per-protocol Gap equals 1 - prior-set confidence by construction, so any
// EXCELLENT/GOOD/ADEQUATE rating derived from Gap, Brier, or ECE was
// true-by-construction and carried no calibration signal. The per-protocol
// Rating column (header + the GapRating/BrierRating/ECERating badges) was
// removed; the measured Gap column (GapDisplay) stays.
//
// The Go-side rating fields (GapRating/BrierRating/ECERating) and their
// ratingFromX helpers deliberately REMAIN: the anti-gaming test
// TestCalibrationPunishesOverconfidentFailures asserts they worsen under
// injected failures. This guard protects the TEMPLATE from re-rendering them;
// it does not touch the Go fields.
//
// Fails the build if confidence.html re-references a per-protocol rating field
// or re-adds a "Rating" column header.
func TestConfidenceTemplateNoRatingColumn(t *testing.T) {
	tmpl, err := os.ReadFile("../../templates/confidence.html")
	if err != nil {
		t.Fatalf("reading confidence.html template: %v", err)
	}
	tbody := string(tmpl)

	// (1) The per-protocol rating badge fields must not be referenced by the
	// template. They remain valid Go fields for the anti-gaming test; the
	// regression is the template rendering them again.
	for _, field := range []string{"GapRating", "BrierRating", "ECERating"} {
		if strings.Contains(tbody, field) {
			t.Errorf("confidence.html references %s: the per-protocol rating was removed as true-by-construction on an all-pass corpus (PR #584); keep the measured Gap column and do not re-render a rating badge", field)
		}
	}

	// (2) No table may re-introduce a "Rating" column header. The
	// word-boundary match keeps embedded words (operating, integrating) from
	// tripping it.
	ratingCol := regexp.MustCompile(`(?i)<th\b[^>]*>[^<]*\brating\b`)
	if m := ratingCol.FindString(tbody); m != "" {
		t.Errorf("confidence.html re-introduced a Rating column header (matched %q): the per-protocol Gap is true-by-construction on an all-pass corpus and must not be rated", m)
	}
}
