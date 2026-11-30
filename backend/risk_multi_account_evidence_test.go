package main

import (
	"context"
	"fmt"
	"reflect"
	"testing"
)

func riskMultiAccountEvidenceService(ids ...int64) *dashboardService {
	service := riskTestService()
	service.config.NetworkHistoryComplete = true
	state := service.userState()
	state.initialized = true
	for _, id := range ids {
		state.demo[id] = managedUserRecord{ID: id, Status: 1, Role: 1}
	}
	return service
}

func TestRiskMultiAccountPreparedIncludesOlderDirectMatrixGroups(t *testing.T) {
	service := riskMultiAccountEvidenceService(1, 2, 3, 4)
	config := defaultRiskConfig()
	config.WindowSeconds = 3600
	const end int64 = 1800000000
	events := []networkEvent{
		matrixTestEvent("older-login-1", networkSourceLogin, 1, end-2*86400, "1.1.1.1", 0),
		matrixTestEvent("older-login-2", networkSourceLogin, 2, end-2*86400+1, "1.1.1.1", 0),
		matrixTestEvent("older-call-2", networkSourceCall, 2, end-86400, "8.8.8.8", 2),
		matrixTestEvent("older-call-3", networkSourceCall, 3, end-86400+1, "8.8.8.8", 3),
		matrixTestEvent("isolated-4", networkSourceCall, 4, end-60, "9.9.9.9", 4),
	}
	prepared, err := service.prepareRiskScanEvidence(context.Background(), config, []int64{1, 2, 3, 4}, end,
		newRiskEventSnapshot(events, nil))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(prepared.Groups, [][]int64{{1, 2}, {2, 3}}) {
		t.Fatalf("matrix relationships older than the short rule window were omitted from AI groups: %+v", prepared.Groups)
	}
	if len(prepared.related.groups) != 0 {
		t.Fatal("multi-account review broadened the deterministic scoring window")
	}
}

func TestRiskMultiAccountPeerEvidenceInvalidatesOnlyDirectMembers(t *testing.T) {
	service := riskMultiAccountEvidenceService(1, 2, 3, 4)
	config := defaultRiskConfig()
	config.WindowSeconds = 3600
	const end int64 = 1800000000
	events := []networkEvent{
		matrixTestEvent("login-1", networkSourceLogin, 1, end-2*86400, "1.1.1.1", 0),
		matrixTestEvent("login-2", networkSourceLogin, 2, end-2*86400+1, "1.1.1.1", 0),
		matrixTestEvent("call-2", networkSourceCall, 2, end-86400, "8.8.8.8", 2),
		matrixTestEvent("call-3", networkSourceCall, 3, end-86400+1, "8.8.8.8", 3),
		matrixTestEvent("isolated-4", networkSourceCall, 4, end-60, "9.9.9.9", 4),
	}
	prepare := func(events []networkEvent, at int64) *riskPreparedScanEvidence {
		t.Helper()
		prepared, err := service.prepareRiskScanEvidence(context.Background(), config, []int64{1, 2, 3, 4}, at,
			newRiskEventSnapshot(events, map[string]any{"call_cursor": fmt.Sprint(at)}))
		if err != nil {
			t.Fatal(err)
		}
		return prepared
	}
	initial := prepare(events, end)
	reordered := append([]networkEvent(nil), events...)
	for left, right := 0, len(reordered)-1; left < right; left, right = left+1, right-1 {
		reordered[left], reordered[right] = reordered[right], reordered[left]
	}
	stable := prepare(reordered, end+1)
	for _, id := range []int64{1, 2, 3, 4} {
		if initial.Fingerprints[id] == "" || initial.Fingerprints[id] != stable.Fingerprints[id] {
			t.Fatalf("event order, moving clock or unrelated cursor invalidated member %d", id)
		}
	}
	changed := append(append([]networkEvent(nil), events...),
		matrixTestEvent("new-peer-activity", networkSourceCall, 1, end-86400, "4.2.2.1", 1))
	peer := prepare(changed, end+1)
	for _, id := range []int64{1, 2} {
		if initial.Fingerprints[id] == peer.Fingerprints[id] {
			t.Fatalf("new activity by a direct group member failed to invalidate account %d", id)
		}
	}
	for _, id := range []int64{3, 4} {
		if initial.Fingerprints[id] != peer.Fingerprints[id] {
			t.Fatalf("unrelated or merely transitively linked activity invalidated account %d", id)
		}
	}
}

func TestRiskMultiAccountEvidenceUsesKnownAccountsWithoutChangingRuleScores(t *testing.T) {
	service := riskMultiAccountEvidenceService(1, 2)
	config := defaultRiskConfig()
	config.WindowSeconds = 3600
	const end int64 = 1800000000
	events := []networkEvent{
		matrixTestEvent("older-login-1", networkSourceLogin, 1, end-2*86400, "1.1.1.1", 0),
		matrixTestEvent("older-login-2", networkSourceLogin, 2, end-2*86400+1, "1.1.1.1", 0),
		matrixTestEvent("older-call-1", networkSourceCall, 1, end-86400, "8.8.8.8", 7),
		matrixTestEvent("older-call-2", networkSourceCall, 2, end-86400+1, "8.8.8.8", 7),
		matrixTestEvent("unknown-login", networkSourceLogin, 99, end-2*86400, "1.1.1.1", 0),
		matrixTestEvent("unknown-call", networkSourceCall, 99, end-86400, "8.8.8.8", 7),
		matrixTestEvent("recent-call", networkSourceCall, 1, end-60, "9.9.9.9", 1),
	}
	events[0].BrowserID, events[1].BrowserID, events[4].BrowserID = "verified-browser", "verified-browser", "verified-browser"
	snapshot := newRiskEventSnapshot(events, nil)
	prepared, err := service.prepareRiskScanEvidence(context.Background(), config, []int64{1, 2}, end, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	assessment, err := service.riskRuleAssessment(context.Background(), 1, config, "multi-account", end, snapshot, prepared)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(prepared.Groups, [][]int64{{1, 2}}) || len(assessment.MultiAccountEvidence) != 4 {
		t.Fatalf("real direct account evidence was lost or expanded by unknown accounts: groups=%+v evidence=%+v",
			prepared.Groups, assessment.MultiAccountEvidence)
	}
	for _, evidence := range assessment.MultiAccountEvidence {
		if evidence.TotalUsers != 2 || evidence.Events != 2 || !reflect.DeepEqual(evidence.UserIDs, []int64{1, 2}) {
			t.Fatalf("unknown account or duplicate source event polluted direct evidence: %+v", evidence)
		}
	}
	if assessment.WindowStart != end-3600 || assessment.MultiAccountWindowStart != end-7*86400 ||
		assessment.MultiAccountWindowEnd != end || assessment.MultiAccountWindowSeconds != 7*86400 ||
		!assessment.MultiAccountHistoryComplete || assessment.MultiAccountFingerprint == "" ||
		assessment.MultiAccountFingerprint != prepared.MultiAccountFingerprints[1] {
		t.Fatalf("independent multi-account evidence window/fingerprint was not preserved: %+v", assessment)
	}
	if len(assessment.RelatedEvidence) != 0 || len(assessment.Findings) != 0 || assessment.Score != 0 ||
		assessment.Level != "low" || assessment.AutoEligible || assessment.ProposedAction != "observe" ||
		assessment.Features.Calls != 1 || assessment.Features.LoginSuccesses != 0 {
		t.Fatalf("historical account relationships changed the short-window deterministic decision: %+v", assessment)
	}
}

func TestRiskMultiAccountEvidenceRespectsDisabledModeAndReadFloor(t *testing.T) {
	service := riskMultiAccountEvidenceService(1, 2, 3)
	config := defaultRiskConfig()
	config.WindowSeconds = 3600
	const end int64 = 1800000000
	events := []networkEvent{
		matrixTestEvent("older-login-1", networkSourceLogin, 1, end-2*86400, "1.1.1.1", 0),
		matrixTestEvent("older-login-2", networkSourceLogin, 2, end-2*86400+1, "1.1.1.1", 0),
		matrixTestEvent("current-login-2", networkSourceLogin, 2, end-120, "8.8.8.8", 0),
		matrixTestEvent("current-login-3", networkSourceLogin, 3, end-60, "8.8.8.8", 0),
	}
	prepare := func() (*riskPreparedScanEvidence, riskAssessment) {
		t.Helper()
		snapshot := newRiskEventSnapshot(events, nil)
		prepared, err := service.prepareRiskScanEvidence(context.Background(), config, []int64{1, 2, 3}, end, snapshot)
		if err != nil {
			t.Fatal(err)
		}
		assessment, err := service.riskRuleAssessment(context.Background(), 2, config, "multi-account", end, snapshot, prepared)
		if err != nil {
			t.Fatal(err)
		}
		return prepared, assessment
	}
	config.MultiAccountEnabled = false
	disabled, assessment := prepare()
	if !reflect.DeepEqual(disabled.Groups, [][]int64{{2, 3}}) || len(assessment.MultiAccountEvidence) != 0 ||
		assessment.MultiAccountFingerprint != "" || assessment.MultiAccountWindowStart != 0 ||
		assessment.MultiAccountWindowEnd != 0 || assessment.MultiAccountWindowSeconds != 0 ||
		assessment.MultiAccountHistoryComplete || len(assessment.RelatedEvidence) != 1 {
		t.Fatalf("disabled multi-account mode changed original rule groups or retained historical AI evidence: %+v", assessment)
	}
	config.MultiAccountEnabled = true
	service.logReadFloor.Store(end - 86400)
	clamped, assessment := prepare()
	if !reflect.DeepEqual(clamped.Groups, [][]int64{{2, 3}}) ||
		assessment.MultiAccountWindowStart != end-86400 || assessment.MultiAccountWindowSeconds != 7*86400 ||
		len(assessment.MultiAccountEvidence) != 1 {
		t.Fatalf("locked log read floor allowed historical account evidence: groups=%+v assessment=%+v", clamped.Groups, assessment)
	}
	config.MultiAccountWindowSeconds = 30 * 86400
	_, assessment = prepare()
	if assessment.MultiAccountWindowSeconds != 30*86400 ||
		assessment.MultiAccountWindowEnd-assessment.MultiAccountWindowStart != 86400 {
		t.Fatalf("a floor-clamped manual matrix window lost its original configured duration: %+v", assessment)
	}
	config.MultiAccountWindowSeconds = 0
	_, assessment = prepare()
	if assessment.MultiAccountWindowSeconds != 7*86400 {
		t.Fatal("legacy zero-valued multi-account duration was not saved as its effective seven-day policy")
	}
	service.config.NetworkHistoryComplete = false
	_, assessment = prepare()
	if assessment.MultiAccountHistoryComplete {
		t.Fatal("multi-account history completeness inherited an unrelated shorter rule-window claim")
	}
}

func TestRiskMultiAccountChangedPeerEvidenceReopensFalsePositiveReview(t *testing.T) {
	service := riskMultiAccountEvidenceService(1, 2)
	config := defaultRiskConfig()
	const end int64 = 1800000000
	events := []networkEvent{
		matrixTestEvent("login-1", networkSourceLogin, 1, end-2*86400, "1.1.1.1", 0),
		matrixTestEvent("login-2", networkSourceLogin, 2, end-2*86400+1, "1.1.1.1", 0),
	}
	prepare := func(events []networkEvent) (*riskPreparedScanEvidence, riskAssessment) {
		t.Helper()
		snapshot := newRiskEventSnapshot(events, nil)
		prepared, err := service.prepareRiskScanEvidence(context.Background(), config, []int64{1, 2}, end, snapshot)
		if err != nil {
			t.Fatal(err)
		}
		assessment, err := service.riskRuleAssessment(context.Background(), 1, config, "multi-account", end, snapshot, prepared)
		if err != nil {
			t.Fatal(err)
		}
		return prepared, assessment
	}
	initial, _ := prepare(events)
	review := riskReviewRecord{
		ID: "historical-multi-account-review", UserID: 1, AssessmentID: "earlier-assessment",
		Status: "false_positive", Reason: "verified shared gateway",
		RuleVersion: config.Version, DetectionRevision: riskDetectionRevision,
		RulesFingerprint: initial.RulesFingerprints[1],
	}
	if err := service.risk.put(context.Background(), "review:user:1", review); err != nil {
		t.Fatal(err)
	}
	unchanged, reviewed := prepare(events)
	if reviewed.Review == nil || reviewed.Review.Status != "false_positive" ||
		unchanged.MultiAccountFingerprints[1] != initial.MultiAccountFingerprints[1] ||
		unchanged.Fingerprints[1] == initial.Fingerprints[1] {
		t.Fatal("same-evidence review was lost or changed the underlying multi-account relationship fingerprint")
	}
	changed := append(append([]networkEvent(nil), events...),
		matrixTestEvent("new-peer-activity", networkSourceCall, 2, end-86400, "8.8.8.8", 2))
	newEvidence, reopened := prepare(changed)
	if reopened.Review != nil || reopened.LatestReview == nil || reopened.LatestReview.Status != "false_positive" ||
		newEvidence.RulesFingerprints[1] == initial.RulesFingerprints[1] ||
		newEvidence.MultiAccountFingerprints[1] == initial.MultiAccountFingerprints[1] {
		t.Fatal("new peer evidence remained exempted by an old false-positive review")
	}
}

func TestRiskMultiAccountFingerprintSeparatesRuleThresholdsAndProvider(t *testing.T) {
	service := riskMultiAccountEvidenceService(1, 2)
	config := defaultRiskConfig()
	const end int64 = 1800000000
	events := []networkEvent{
		matrixTestEvent("login-1", networkSourceLogin, 1, end-2*86400, "1.1.1.1", 0),
		matrixTestEvent("login-2", networkSourceLogin, 2, end-2*86400+1, "1.1.1.1", 0),
	}
	prepare := func(config riskConfig) *riskPreparedScanEvidence {
		t.Helper()
		prepared, err := service.prepareRiskScanEvidence(context.Background(), config, []int64{1, 2}, end,
			newRiskEventSnapshot(events, nil))
		if err != nil {
			t.Fatal(err)
		}
		return prepared
	}
	initial := prepare(config)
	changed := config
	changed.MaxRequestsPerMinute++
	changed.AI.Model, changed.AI.APIKey = "new-model", "new-key"
	otherRule := prepare(changed)
	if initial.MultiAccountFingerprints[1] == "" ||
		otherRule.MultiAccountFingerprints[1] != initial.MultiAccountFingerprints[1] ||
		otherRule.RulesFingerprints[1] == initial.RulesFingerprints[1] {
		t.Fatal("unrelated rule/provider settings changed the canonical matrix relationship fingerprint")
	}
	service.logReadFloor.Store(end - 3*86400)
	if got := prepare(config); got.MultiAccountFingerprints[1] == initial.MultiAccountFingerprints[1] {
		t.Fatal("changed global read floor reused stale multi-account coverage")
	}
	service.config.NetworkHistoryComplete = false
	incomplete := prepare(config)
	service.config.NetworkHistoryComplete = true
	if complete := prepare(config); complete.MultiAccountFingerprints[1] == incomplete.MultiAccountFingerprints[1] {
		t.Fatal("changed multi-account history coverage reused a previous relationship fingerprint")
	}
}

func TestRiskMultiAccountPresentationLimitsDoNotTrimPreparedGroupsOrFingerprints(t *testing.T) {
	ids := []int64{}
	for id := int64(1); id <= 42; id++ {
		ids = append(ids, id)
	}
	service := riskMultiAccountEvidenceService(ids...)
	config := defaultRiskConfig()
	const end int64 = 1800000000
	events := []networkEvent{}
	for id := int64(1); id <= 30; id++ {
		events = append(events, matrixTestEvent(fmt.Sprintf("large-login-%d", id),
			networkSourceLogin, id, end-2*86400, "1.1.1.1", 0))
	}
	for peer := int64(31); peer <= 42; peer++ {
		for _, id := range []int64{1, peer} {
			events = append(events, matrixTestEvent(fmt.Sprintf("token-%d-%d", peer, id),
				networkSourceCall, id, end-2*86400, "", peer))
		}
	}
	prepare := func(events []networkEvent) (*riskPreparedScanEvidence, riskAssessment) {
		t.Helper()
		snapshot := newRiskEventSnapshot(events, nil)
		prepared, err := service.prepareRiskScanEvidence(context.Background(), config, ids, end, snapshot)
		if err != nil {
			t.Fatal(err)
		}
		assessment, err := service.riskRuleAssessment(context.Background(), 1, config, "bounded", end, snapshot, prepared)
		if err != nil {
			t.Fatal(err)
		}
		return prepared, assessment
	}
	prepared, assessment := prepare(events)
	if len(prepared.Groups) != 13 || len(assessment.MultiAccountEvidence) != 10 || !assessment.MultiAccountEvidenceTruncated {
		t.Fatalf("presentation bounds changed full direct group coverage: groups=%d evidence=%+v",
			len(prepared.Groups), assessment.MultiAccountEvidence)
	}
	if evidence := assessment.MultiAccountEvidence[0]; evidence.TotalUsers != 30 || len(evidence.UserIDs) != 20 ||
		!evidence.Truncated || evidence.Events != 30 {
		t.Fatalf("bounded member presentation lost exact group/event counts: %+v", evidence)
	}
	hidden := prepared.multiAccountRelated.byUser[1][12]
	peer := hidden.memberIDs[len(hidden.memberIDs)-1]
	changed := append(append([]networkEvent(nil), events...),
		matrixTestEvent("hidden-peer-activity", networkSourceCall, peer, end-86400, "", 0))
	updated, _ := prepare(changed)
	if updated.MultiAccountFingerprints[1] == prepared.MultiAccountFingerprints[1] {
		t.Fatal("a relationship omitted by presentation bounds did not invalidate cached multi-account evidence")
	}
}
