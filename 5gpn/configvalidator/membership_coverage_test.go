package configvalidator

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestMembershipCoverageUnknownReachesFinalDecline(t *testing.T) {
	for _, fields := range []string{"proxies: [static-z]", `proxies: [static-z], filter: "(?=z)z"`, `proxies: [static-z], exclude-type: "http"`, "use: [p]"} {
		t.Run(fields, func(t *testing.T) {
			r, snapshot, pins, _, _ := providerMembershipFixture(t, "select", fields)
			proof, err := VerifyAssetEvidence(context.Background(), r, snapshot, pins)
			if err != nil {
				t.Fatal(err)
			}
			for _, withAssets := range []bool{false, true} {
				var coverage membershipCoverage
				var verdict Verdict
				if withAssets {
					err = proof.checkTransactionCoverage(context.Background(), r, pins, &coverage)
					if err != nil {
						t.Fatal(err)
					}
					verdict, err = ValidateWithAssets(context.Background(), r, snapshot, pins)
				} else {
					err = checkReferencesCoverage(context.Background(), r.Candidate, nil, &coverage)
					if err != nil {
						t.Fatal(err)
					}
					verdict, err = Validate(context.Background(), r)
				}
				unknown := strings.Contains(fields, "filter:") || strings.Contains(fields, "exclude-type:") || (!withAssets && fields == "use: [p]")
				if coverage.checked != 1 || coverage.supported+coverage.unknown != 1 || (coverage.unknown != 0) != unknown {
					t.Fatalf("coverage=%+v assets=%v", coverage, withAssets)
				}
				if verdict.Approved || err == nil || !strings.Contains(err.Error(), "no approval issued") {
					t.Fatal("necessary coverage became approval")
				}
				if strings.Contains(err.Error(), "membership coverage incomplete") != unknown {
					t.Fatalf("unknown coverage lost before final gate: %v", err)
				}
			}
		})
	}
}

func TestMembershipCoverageNeverPublishedOnFailure(t *testing.T) {
	r, snapshot, pins, _, _ := providerMembershipFixture(t, "select", `proxies: [static-z], filter: "(?=z)z"`)
	bad := []byte(strings.Replace(string(r.Candidate), "MATCH,static-a", "MATCH,missing", 1))
	coverage := membershipCoverage{9, 9, 9}
	if err := checkReferencesCoverage(context.Background(), bad, nil, &coverage); err == nil || coverage != (membershipCoverage{}) {
		t.Fatalf("partial coverage escaped error: %+v %v", coverage, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	coverage = membershipCoverage{9, 9, 9}
	if err := checkReferencesCoverage(ctx, r.Candidate, nil, &coverage); !errors.Is(err, context.Canceled) || coverage != (membershipCoverage{}) {
		t.Fatalf("cancellation coverage: %+v %v", coverage, err)
	}
	proof, err := VerifyAssetEvidence(context.Background(), r, snapshot, pins)
	if err != nil {
		t.Fatal(err)
	}
	pins.Generation = "stale"
	coverage = membershipCoverage{9, 9, 9}
	if err := proof.checkTransactionCoverage(context.Background(), r, pins, &coverage); err == nil || coverage != (membershipCoverage{}) {
		t.Fatalf("stale coverage: %+v %v", coverage, err)
	}
	for _, c := range []membershipCoverage{{}, {1, 1, 0}, {1, 0, 1}, {1, 0, 0}} {
		if err := semanticApprovalUnavailable(c); err == nil || !strings.Contains(err.Error(), "no approval issued") {
			t.Fatal("coverage can approve")
		}
	}
}
