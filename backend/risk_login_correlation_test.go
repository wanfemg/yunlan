package main

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"testing"
)

const riskLoginCorrelationTestUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

func riskLoginCorrelationTestEvent(id string, userID, at int64, ip, agent string) networkEvent {
	return networkEvent{
		ID: id, Source: networkSourceLogin, UserID: userID, OccurredAt: at, IP: ip,
		UserAgent: agent, Result: "success",
		Metadata: map[string]string{"ip_source": "newapi_native_login_audit"},
	}
}

func riskLoginCorrelationEvidenceFor(t *testing.T, events []networkEvent, userID, start, end int64) riskRelatedEvidence {
	t.Helper()
	evidence, _ := riskRelatedEvidenceForUser(newRiskRelatedIndex(events, start, end), userID)
	for _, item := range evidence {
		if item.Type == "shared_login_ip" {
			return item
		}
	}
	return riskRelatedEvidence{}
}

func TestRiskLoginCorrelationOnlyPairsNativeCloseBrowserLogins(t *testing.T) {
	base := riskLoginCorrelationTestEvent("a", 101, 1000, "8.8.8.8", riskLoginCorrelationTestUA)
	for _, test := range []struct {
		name string
		edit func(*networkEvent)
	}{
		{"different-client", func(e *networkEvent) { e.UserAgent = riskLoginCorrelationTestUA + " extra-browser-version" }},
		{"missing-client", func(e *networkEvent) { e.UserAgent = "" }},
		{"generic-client", func(e *networkEvent) { e.UserAgent = "SiteAdmin-OwnerLogin/1.0" }},
		{"crawler-client", func(e *networkEvent) { e.UserAgent = riskLoginCorrelationTestUA + " Googlebot/2.1" }},
		{"unknown-client", func(e *networkEvent) { e.UserAgent = "unknown" }},
		{"malformed-client", func(e *networkEvent) { e.UserAgent = riskLoginCorrelationTestUA + "\r\n" + "injected" }},
		{"different-ip", func(e *networkEvent) { e.IP = "1.1.1.1" }},
		{"private-ip", func(e *networkEvent) { e.IP = "192.168.1.3" }},
		{"failed-login", func(e *networkEvent) { e.Result = "failure" }},
		{"call-event", func(e *networkEvent) { e.Source = networkSourceCall }},
		{"unverified-source", func(e *networkEvent) { e.Metadata = nil }},
		{"distant-time", func(e *networkEvent) { e.OccurredAt = base.OccurredAt + 86401 }},
		{"outside-window", func(e *networkEvent) { e.OccurredAt = 200000 }},
		{"same-account", func(e *networkEvent) { e.UserID = 101 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			peer := riskLoginCorrelationTestEvent("b", 102, 1060, "8.8.8.8", riskLoginCorrelationTestUA)
			test.edit(&peer)
			evidence := riskLoginCorrelationEvidenceFor(t, []networkEvent{base, peer}, 101, 1, 100000)
			if len(evidence.LoginPatterns) != 0 || riskLoginPatternsSupportSuspected(evidence, 101) {
				t.Fatalf("unsupported login correlation was accepted: %+v", evidence)
			}
		})
	}
}

func TestRiskLoginCorrelationCountsAdjacentSwitchesWithoutTransitiveInheritance(t *testing.T) {
	events := []networkEvent{
		riskLoginCorrelationTestEvent("a1", 101, 100, "8.8.8.8", riskLoginCorrelationTestUA),
		riskLoginCorrelationTestEvent("a1-duplicate-row", 101, 100, "8.8.8.8", riskLoginCorrelationTestUA),
		riskLoginCorrelationTestEvent("a2", 101, 110, "8.8.8.8", riskLoginCorrelationTestUA),
		riskLoginCorrelationTestEvent("b1", 102, 160, "8.8.8.8", riskLoginCorrelationTestUA),
		riskLoginCorrelationTestEvent("c1", 103, 200, "8.8.8.8", riskLoginCorrelationTestUA),
		riskLoginCorrelationTestEvent("a-day2", 101, 90000, "8.8.8.8", riskLoginCorrelationTestUA),
		riskLoginCorrelationTestEvent("b-day2", 102, 90090, "8.8.8.8", riskLoginCorrelationTestUA),
		riskLoginCorrelationTestEvent("isolated", 104, 180000, "8.8.8.8", riskLoginCorrelationTestUA),
	}
	evidence := riskLoginCorrelationEvidenceFor(t, events, 101, 1, 200000)
	if len(evidence.LoginPatterns) != 1 {
		t.Fatalf("one account inherited unrelated pairs in its IP group: %+v", evidence.LoginPatterns)
	}
	pattern := evidence.LoginPatterns[0]
	if pattern.PeerUserID != 102 || pattern.ClosePairs != 2 || pattern.DistinctDays != 2 ||
		pattern.MinGapSeconds != 50 || pattern.MaxGapSeconds != 90 || len(pattern.Samples) != 2 ||
		!riskLoginPatternsSupportSuspected(evidence, 101) {
		t.Fatalf("repeated direct pair evidence was not exact: %+v", pattern)
	}
	isolated := riskLoginCorrelationEvidenceFor(t, events, 104, 1, 200000)
	if len(isolated.LoginPatterns) != 0 || riskLoginPatternsSupportSuspected(isolated, 104) {
		t.Fatal("isolated shared-exit member inherited another pair's close logins")
	}
	reordered := append([]networkEvent(nil), events...)
	sort.Slice(reordered, func(i, j int) bool { return reordered[i].ID > reordered[j].ID })
	again := riskLoginCorrelationEvidenceFor(t, reordered, 101, 1, 200000)
	if !reflect.DeepEqual(evidence, again) {
		t.Fatal("input event order changed correlation evidence")
	}
}

func TestRiskLoginCorrelationRejectsForeignOrMalformedPatternEvidence(t *testing.T) {
	valid := riskLoginCorrelationEvidenceFor(t, []networkEvent{
		riskLoginCorrelationTestEvent("a", 101, 100, "8.8.8.8", riskLoginCorrelationTestUA),
		riskLoginCorrelationTestEvent("b", 102, 160, "8.8.8.8", riskLoginCorrelationTestUA),
	}, 101, 1, 200)
	if !riskLoginPatternsSupportSuspected(valid, 101) {
		t.Fatal("valid combination evidence did not support an AI suspicion")
	}
	for _, test := range []struct {
		name string
		edit func(*riskRelatedEvidence)
	}{
		{"foreign-peer", func(e *riskRelatedEvidence) { e.LoginPatterns[0].PeerUserID = 999 }},
		{"self-peer", func(e *riskRelatedEvidence) { e.LoginPatterns[0].PeerUserID = 101 }},
		{"different-source", func(e *riskRelatedEvidence) { e.Source = networkSourceCall }},
		{"different-relation", func(e *riskRelatedEvidence) { e.Type = "shared_call_ip" }},
		{"empty-client", func(e *riskRelatedEvidence) { e.LoginPatterns[0].ClientKey = "" }},
		{"invented-client", func(e *riskRelatedEvidence) { e.LoginPatterns[0].ClientUserAgent = "curl/8" }},
		{"invalid-client-hash", func(e *riskRelatedEvidence) { e.LoginPatterns[0].ClientKey = "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz" }},
		{"invalid-count", func(e *riskRelatedEvidence) { e.LoginPatterns[0].ClosePairs = 0 }},
		{"invalid-days", func(e *riskRelatedEvidence) { e.LoginPatterns[0].DistinctDays = 2 }},
		{"invalid-gap", func(e *riskRelatedEvidence) { e.LoginPatterns[0].MaxGapSeconds = 86401 }},
		{"invalid-bounds", func(e *riskRelatedEvidence) { e.LoginPatterns[0].FirstSeen = 500 }},
		{"foreign-sample", func(e *riskRelatedEvidence) { e.LoginPatterns[0].Samples[0].AccountAt = 1 }},
		{"invented-gap", func(e *riskRelatedEvidence) { e.LoginPatterns[0].Samples[0].GapSeconds = 5 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			payload, _ := json.Marshal(valid)
			var evidence riskRelatedEvidence
			if err := json.Unmarshal(payload, &evidence); err != nil {
				t.Fatal(err)
			}
			test.edit(&evidence)
			if riskLoginPatternsSupportSuspected(evidence, 101) {
				t.Fatalf("malformed pair evidence was accepted: %+v", evidence)
			}
		})
	}
	if riskLoginPatternsSupportSuspected(valid, 999) {
		t.Fatal("foreign target inherited valid login pair evidence")
	}
}

func TestRiskLoginCorrelationBoundsPeersAndRetainsEvidenceOwnership(t *testing.T) {
	events := []networkEvent{}
	for i := int64(0); i < 25; i++ {
		at := 100 + i*1000
		events = append(events,
			riskLoginCorrelationTestEvent(fmt.Sprintf("self-%d", i), 1000, at, "8.8.8.8", riskLoginCorrelationTestUA),
			riskLoginCorrelationTestEvent(fmt.Sprintf("peer-%d", i), i+1, at+60, "8.8.8.8", riskLoginCorrelationTestUA))
	}
	evidence := riskLoginCorrelationEvidenceFor(t, events, 1000, 1, 100000)
	if len(evidence.LoginPatterns) != 5 || !evidence.LoginPatternsTruncated ||
		len(evidence.UserIDs) != 20 || !evidence.Truncated ||
		!riskLoginPatternsSupportSuspected(evidence, 1000) {
		t.Fatalf("large group presentation did not retain bounded valid pair evidence: %+v", evidence)
	}
	members := map[int64]bool{}
	for _, id := range evidence.UserIDs {
		members[id] = true
	}
	for _, pattern := range evidence.LoginPatterns {
		if !members[pattern.PeerUserID] {
			t.Fatal("bounded presentation discarded an actual pattern peer")
		}
	}
}

func TestRiskLoginCorrelationLargeSharedExitStaysDirectAndBounded(t *testing.T) {
	const count = 5000
	events := make([]networkEvent, 0, count)
	for id := int64(1); id <= count; id++ {
		events = append(events, riskLoginCorrelationTestEvent(fmt.Sprintf("same-second-%d", id),
			id, 100, "8.8.8.8", riskLoginCorrelationTestUA))
	}
	index := newRiskRelatedIndex(events, 1, 200)
	if len(index.groups) != 1 || len(index.groups[0].users) != count {
		t.Fatal("shared exit lost exact member counts")
	}
	patterns := 0
	for id := int64(1); id <= count; id++ {
		evidence, _ := riskRelatedEvidenceForUser(index, id)
		if len(evidence) != 1 || len(evidence[0].LoginPatterns) > 2 {
			t.Fatalf("shared exit expanded pair evidence beyond adjacent observations for %d", id)
		}
		patterns += len(evidence[0].LoginPatterns)
	}
	if patterns != (count-1)*2 {
		t.Fatalf("pair summary expanded to all members or lost adjacent facts: %d", patterns)
	}
}

func TestRiskLoginCorrelationPreparedFingerprintTracksClientAndNearTimeChanges(t *testing.T) {
	service := riskMultiAccountEvidenceService(101, 102, 103, 104)
	config := defaultRiskConfig()
	now := service.now().Unix()
	events := []networkEvent{
		riskLoginCorrelationTestEvent("a", 101, now-10000, "8.8.8.8", riskLoginCorrelationTestUA),
		riskLoginCorrelationTestEvent("b", 102, now-9940, "8.8.8.8", riskLoginCorrelationTestUA),
		riskLoginCorrelationTestEvent("c", 103, now-5000, "1.1.1.1", riskLoginCorrelationTestUA),
		riskLoginCorrelationTestEvent("d", 104, now-4940, "1.1.1.1", riskLoginCorrelationTestUA),
	}
	prepare := func(events []networkEvent, at int64) *riskPreparedScanEvidence {
		t.Helper()
		prepared, err := service.prepareRiskScanEvidence(context.Background(), config, []int64{101, 102, 103, 104},
			at, newRiskEventSnapshot(events, nil))
		if err != nil {
			t.Fatal(err)
		}
		return prepared
	}
	initial := prepare(events, now)
	stable := prepare(events, now+1)
	for _, id := range []int64{101, 102, 103, 104} {
		if initial.MultiAccountFingerprints[id] != stable.MultiAccountFingerprints[id] {
			t.Fatalf("clock-only change invalidated login combination account %d", id)
		}
	}
	changed := append([]networkEvent(nil), events...)
	changed[1].UserAgent += " different-client"
	next := prepare(changed, now)
	for _, id := range []int64{101, 102} {
		if initial.MultiAccountFingerprints[id] == next.MultiAccountFingerprints[id] {
			t.Fatalf("changed peer client did not invalidate direct login pair %d", id)
		}
	}
	for _, id := range []int64{103, 104} {
		if initial.MultiAccountFingerprints[id] != next.MultiAccountFingerprints[id] {
			t.Fatalf("unrelated client change invalidated account %d", id)
		}
	}
	snapshot := newRiskEventSnapshot(events, nil)
	prepared := prepare(events, now)
	assessment, err := service.riskRuleAssessment(context.Background(), 101, config, "", now, snapshot, prepared)
	if err != nil {
		t.Fatal(err)
	}
	if assessment.Score != 0 || assessment.AutoEligible || assessment.ProposedAction != "observe" ||
		len(assessment.MultiAccountEvidence) != 1 || !riskLoginPatternsSupportSuspected(assessment.MultiAccountEvidence[0], 101) {
		t.Fatalf("login combination either lost its evidence or granted automatic rule authority: %+v", assessment)
	}
}

func TestRiskLoginCorrelationNativeNearTimeClientIPReachesEvidence(t *testing.T) {
	events := []networkEvent{
		riskLoginCorrelationTestEvent("first", 101, 100, "8.8.8.8", riskLoginCorrelationTestUA),
		riskLoginCorrelationTestEvent("second", 102, 160, "8.8.8.8", riskLoginCorrelationTestUA),
	}
	index := newRiskRelatedIndex(events, 1, 500)
	evidence, _ := riskRelatedEvidenceForUser(index, 101)
	payload, err := json.Marshal(evidence)
	if err != nil {
		t.Fatal(err)
	}
	var actual []struct {
		Type     string `json:"type"`
		Patterns []struct {
			PeerUserID int64 `json:"peer_user_id"`
			ClosePairs int   `json:"close_pairs"`
			MinGap     int64 `json:"min_gap_seconds"`
		} `json:"login_patterns"`
	}
	if err := json.Unmarshal(payload, &actual); err != nil {
		t.Fatal(err)
	}
	if len(actual) != 1 || actual[0].Type != "shared_login_ip" || len(actual[0].Patterns) != 1 ||
		actual[0].Patterns[0].PeerUserID != 102 || actual[0].Patterns[0].ClosePairs != 1 ||
		actual[0].Patterns[0].MinGap != 60 {
		t.Fatalf("native successful logins sharing IP/client within 60s lost their combination evidence: %s", payload)
	}
}
