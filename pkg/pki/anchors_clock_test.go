package pki

import (
	"strings"
	"testing"
	"time"
)

// INF-2186 (1): anchors are judged at the contract's clock, not the wall
// clock, so a render that pins it does not start failing on the day a root
// expires; and an authored root is held to its expiry as an external one is.

func at(t time.Time) func() time.Time { return func() time.Time { return t } }

// An external root valid until 2040-01-01 is trusted before that day and
// refused after it, by the clock the caller sets (the fixture's authored
// root outlives it).
func TestExternalAnchorExpiryFollowsTheClock(t *testing.T) {
	pem, sha := externalRoot(t, externalShape{notAfter: time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC)})
	contract := externalFixture(t, pem, sha)

	if _, err := contract.WithClock(at(time.Date(2039, 12, 31, 0, 0, 0, 0, time.UTC))).TrustAnchors(); err != nil {
		t.Fatalf("TrustAnchors the day before expiry: %v", err)
	}

	_, err := contract.WithClock(at(time.Date(2040, 1, 2, 0, 0, 0, 0, time.UTC))).TrustAnchors()
	if err == nil || !strings.Contains(err.Error(), "expired at 2040-01-01") {
		t.Fatalf("TrustAnchors after expiry = %v, want a refusal naming the expiry", err)
	}
}

// An authored root past its NotAfter is refused too, naming the generation
// to remove; the day before, it is trusted.
func TestAuthoredAnchorExpiryIsChecked(t *testing.T) {
	contract := ceremonyFixture(t)
	createTestRoot(t, contract, newFakeKMS(t))

	anchors, err := contract.TrustAnchors()
	if err != nil {
		t.Fatalf("TrustAnchors: %v", err)
	}

	notAfter := anchors[0].NotAfter

	if _, err := contract.WithClock(at(notAfter.Add(-time.Hour))).TrustAnchors(); err != nil {
		t.Fatalf("TrustAnchors an hour before expiry: %v", err)
	}

	_, err = contract.WithClock(at(notAfter.Add(time.Second))).TrustAnchors()
	if err == nil || !strings.Contains(err.Error(), `generation "example-root-2026-01": certificate expired at`) {
		t.Fatalf("TrustAnchors after the authored root's expiry = %v, want a refusal naming the generation", err)
	}
}

// WithClock leaves the original contract on the wall clock.
func TestWithClockIsACopy(t *testing.T) {
	contract := ceremonyFixture(t)
	pinned := contract.WithClock(at(time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)))

	if contract.clock != nil {
		t.Fatal("WithClock changed the contract it was called on")
	}

	if got := pinned.now(); !got.Equal(time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("pinned clock = %v", got)
	}
}

func TestExpiringAnchors(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	anchors := []TrustAnchor{
		{GenerationID: "expired", NotAfter: now.Add(-time.Hour)},
		{GenerationID: "soon", NotAfter: now.Add(10 * 24 * time.Hour)},
		{GenerationID: "later", NotAfter: now.Add(400 * 24 * time.Hour)},
	}

	got := ExpiringAnchors(anchors, now, 30*24*time.Hour)

	if len(got) != 2 || got[0].GenerationID != "expired" || got[1].GenerationID != "soon" {
		t.Fatalf("ExpiringAnchors = %+v, want expired then soon", got)
	}

	if got := ExpiringAnchors(anchors, now, 0); len(got) != 1 || got[0].GenerationID != "expired" {
		t.Fatalf("ExpiringAnchors with no window = %+v, want only the expired one", got)
	}
}
