// Copyright (c) 2024-2026 IT Help San Diego Inc.
// Licensed under BUSL-1.1 — See LICENSE for terms.

package handlers

import (
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"dnstool/go-server/internal/icae"
)

// TestCalibrationFigureDriftGuard pins the hand-written llms.txt machine layer
// to the figures the confidence page actually computes, so the two layers
// cannot silently drift apart again.
//
// Background (2026-12-20 layer-mismatch audit): llms.txt cited the fresh-prior
// degraded-calibration figures while /confidence served volume-ratcheted ones
// (Brier 0.0001 / ECE 0.0089) under an "excellent" badge. Per the ruling, the
// fresh-prior figures are the honest headline — agreement with an all-pass
// fixture corpus under expert priors, NOT real-world calibration — and the
// volume-weighted figures may appear only as a labeled secondary.
//
// This test fails the build if:
//   - llms.txt's cited Brier/ECE no longer equal the fresh computation,
//   - the "not real-world calibration" caveat disappears from either layer,
//   - the page stops being plumbed to the fresh figures,
//   - the volume-weighted secondary loses its "not a calibration claim" label, or
//   - the isBasedOn reference count cited in llms.txt no longer matches the
//     index page JSON-LD (the 10-vs-11 drift caught in the 2026-12-20 audit).
//
// Scope note: "the page shows the fresh figure" is asserted at the plumbing
// level (the template renders CalibrationFresh.BrierDisplay/ECEDisplay). A
// rendered-pixels check needs the handler's full data map plus a database and
// stays a deploy-time visual; the parse gate (TestParseEmbeddedTemplates) and
// the fresh-computation regression test cover the rest.
func TestCalibrationFigureDriftGuard(t *testing.T) {
	// Fresh-prior degraded calibration: expert-assigned priors only, no
	// scan-volume evidence. Reproducible and volume-independent.
	fresh := icae.RunDegradedCalibration(icae.NewCalibrationEngine())

	freshBrier, err := strconv.ParseFloat(fresh.BrierDisplay, 64)
	if err != nil {
		t.Fatalf("parsing fresh BrierDisplay %q: %v", fresh.BrierDisplay, err)
	}
	freshECE, err := strconv.ParseFloat(fresh.ECEDisplay, 64)
	if err != nil {
		t.Fatalf("parsing fresh ECEDisplay %q: %v", fresh.ECEDisplay, err)
	}

	brierRe := regexp.MustCompile(`Brier Score ([0-9]+\.[0-9]+)`)
	eceRe := regexp.MustCompile(`Expected Severity-Weighting Error ([0-9]+\.[0-9]+)`)
	// isBasedOn is written `isBasedOn` (backtick-quoted) in llms.txt; the
	// optional backtick in the pattern lets the citation be found either way.
	isBasedOnCountRe := regexp.MustCompile("isBasedOn`? links ([0-9]+) RFC/draft references")

	// The actual isBasedOn reference count, measured from the index page
	// JSON-LD (the producer), never from a hand-written list.
	idxData, err := os.ReadFile("../../templates/index.html")
	if err != nil {
		t.Fatalf("reading index.html: %v", err)
	}
	actualRefs := countIsBasedOnRefs(t, string(idxData))

	mirrors := []string{
		"../../../static/llms.txt", // repo-root mirror
		"../../static/llms.txt",    // go-server mirror
	}
	for _, m := range mirrors {
		data, err := os.ReadFile(m)
		if err != nil {
			t.Fatalf("reading llms.txt mirror %s: %v", m, err)
		}
		body := string(data)

		// (1) llms.txt == fresh computation, at the page's display precision.
		if bm := brierRe.FindStringSubmatch(body); bm == nil {
			t.Errorf("%s: no 'Brier Score <n>' citation found", m)
		} else if got, _ := strconv.ParseFloat(bm[1], 64); math.Abs(got-freshBrier) > 1e-9 {
			t.Errorf("%s: llms.txt Brier %s != fresh computation %s — estimator or corpus changed; re-seed llms.txt", m, bm[1], fresh.BrierDisplay)
		}
		if em := eceRe.FindStringSubmatch(body); em == nil {
			t.Errorf("%s: no 'Expected Severity-Weighting Error <n>' citation found", m)
		} else if got, _ := strconv.ParseFloat(em[1], 64); math.Abs(got-freshECE) > 1e-9 {
			t.Errorf("%s: llms.txt ECE %s != fresh computation %s — estimator or corpus changed; re-seed llms.txt", m, em[1], fresh.ECEDisplay)
		}

		// (2) the caveat is present in the machine layer.
		if !strings.Contains(body, "not real-world calibration") {
			t.Errorf("%s: missing the 'not real-world calibration' caveat", m)
		}

		// (3) the isBasedOn reference count llms.txt cites equals the actual
		// count in the index page JSON-LD.
		if rm := isBasedOnCountRe.FindStringSubmatch(body); rm == nil {
			t.Errorf("%s: no 'isBasedOn links <n> RFC/draft references' citation found", m)
		} else if got, _ := strconv.Atoi(rm[1]); got != actualRefs {
			t.Errorf("%s: llms.txt cites %s isBasedOn references but the index page JSON-LD has %d — re-seed llms.txt", m, rm[1], actualRefs)
		}
	}

	// Page layer: same caveat, plumbed to the fresh figures, and the
	// volume-weighted secondary still labeled as not a calibration claim.
	tmpl, err := os.ReadFile("../../templates/confidence.html")
	if err != nil {
		t.Fatalf("reading confidence.html: %v", err)
	}
	tbody := string(tmpl)
	if !strings.Contains(tbody, "not real-world calibration") {
		t.Errorf("confidence.html: missing the 'not real-world calibration' caveat")
	}
	if !strings.Contains(tbody, "CalibrationFresh.BrierDisplay") || !strings.Contains(tbody, "CalibrationFresh.ECEDisplay") {
		t.Errorf("confidence.html: not plumbed to CalibrationFresh.BrierDisplay/ECEDisplay — the page would not show the fresh figures")
	}
	if !strings.Contains(tbody, "Volume-weighted figure") || !strings.Contains(tbody, "not a calibration claim") {
		t.Errorf("confidence.html: volume-weighted secondary missing its 'not a calibration claim' label")
	}
}

// countIsBasedOnRefs counts the CreativeWork references in the JSON-LD
// isBasedOn array of an index page template body.
//
// The homepage JSON-LD lives in one minified <script> line and carries a
// {{.AppVersion}} template action, so it is not valid JSON and cannot be
// json.Unmarshal'd directly. The isBasedOn array contains only flat objects
// (no nested arrays, and no ']' character in any name or URL), so the first
// ']' after the opener closes the array and every reference inside it is a
// "@type":"CreativeWork" object.
func countIsBasedOnRefs(t *testing.T, body string) int {
	t.Helper()
	const opener = `"isBasedOn":[`
	i := strings.Index(body, opener)
	if i < 0 {
		t.Fatalf("index.html JSON-LD has no isBasedOn array")
	}
	rest := body[i+len(opener):]
	j := strings.Index(rest, "]")
	if j < 0 {
		t.Fatalf("index.html isBasedOn array has no closing bracket")
	}
	return strings.Count(rest[:j], `"@type":"CreativeWork"`)
}
