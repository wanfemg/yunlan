package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRiskDirectRelatedEvidenceMatchesMatrixWithoutIPGuilt(t *testing.T) {
	events := []networkEvent{
		matrixTestEvent("login-1", networkSourceLogin, 1, 100, "1.1.1.1", 0),
		matrixTestEvent("login-2", networkSourceLogin, 2, 101, "::ffff:1.1.1.1", 0),
		matrixTestEvent("call-1", networkSourceCall, 1, 102, "8.8.8.8", 9),
		matrixTestEvent("call-2", networkSourceCall, 2, 103, "8.8.8.8", 9),
	}
	events[0].BrowserID, events[1].BrowserID = "observed-browser", "observed-browser"
	config := defaultRiskConfig()
	assessment := evaluateRiskEvents(1, 90, 110, config, events)
	appendRiskRelatedEvidence(&assessment, config, newRiskRelatedIndex(events, 90, 110))
	matrix := buildRiskAccountMatrix(matrixTestUsers(1, 2), events, 90, 110)
	if len(assessment.RelatedEvidence) != 4 || len(matrix.Groups) != 1 {
		t.Fatalf("direct relations differ between account assessment and matrix: assessment=%+v matrix=%+v", assessment.RelatedEvidence, matrix.Groups)
	}
	expected := map[string]string{
		"shared_verified_browser_id": "high", "shared_token": "high",
		"shared_login_ip": "low", "shared_call_ip": "low",
	}
	for _, evidence := range assessment.RelatedEvidence {
		if evidence.Strength != expected[evidence.Type] {
			t.Fatalf("inconsistent evidence strength: %+v", evidence)
		}
		delete(expected, evidence.Type)
	}
	if len(expected) != 0 {
		t.Fatalf("missing evidence: %+v", expected)
	}
	for _, finding := range assessment.Findings {
		if finding.ID != "shared_verified_browser_accounts" && finding.ID != "shared_token_accounts" {
			t.Fatalf("shared IP created an account-abuse finding: %+v", finding)
		}
	}
	if assessment.AutoEligible {
		t.Fatal("direct shared relations authorized automatic action")
	}
}

func TestRiskPreparedFingerprintTracksOnlyRelevantStableEvidence(t *testing.T) {
	service := riskTestService()
	service.config.NetworkHistoryComplete = true
	state := service.userState()
	state.initialized = true
	for _, id := range []int64{1, 2, 3} {
		state.demo[id] = managedUserRecord{ID: id, Username: "fixture", Status: 1, Role: 1, AuthVersion: 2, AuthVersionKnown: true}
	}
	config := defaultRiskConfig()
	config.WindowSeconds = 100
	events := []networkEvent{
		matrixTestEvent("one-current", networkSourceCall, 1, 920, "8.8.8.1", 0),
		matrixTestEvent("one-baseline", networkSourceCall, 1, 850, "8.8.8.1", 0),
		matrixTestEvent("two-current", networkSourceCall, 2, 930, "8.8.8.2", 0),
	}
	first, err := service.prepareRiskScanEvidence(context.Background(), config, []int64{1, 2}, 1000,
		newRiskEventSnapshot(events, map[string]any{"call_cursor": "10"}))
	if err != nil {
		t.Fatal(err)
	}
	unrelated := append(append([]networkEvent(nil), events...),
		matrixTestEvent("three-current", networkSourceCall, 3, 950, "8.8.8.3", 0))
	second, err := service.prepareRiskScanEvidence(context.Background(), config, []int64{1, 2}, 1001,
		newRiskEventSnapshot(unrelated, map[string]any{"call_cursor": "999"}))
	if err != nil {
		t.Fatal(err)
	}
	if first.Fingerprints[1] == "" || first.Fingerprints[1] != second.Fingerprints[1] ||
		first.Fingerprints[2] != second.Fingerprints[2] {
		t.Fatalf("sliding window or unrelated global watermark invalidated account evidence: first=%+v second=%+v", first.Fingerprints, second.Fingerprints)
	}
	changed := append([]networkEvent(nil), unrelated...)
	changed[1].Result = "failure"
	third, err := service.prepareRiskScanEvidence(context.Background(), config, []int64{1, 2}, 1001,
		newRiskEventSnapshot(changed, nil))
	if err != nil {
		t.Fatal(err)
	}
	if third.Fingerprints[1] == second.Fingerprints[1] || third.Fingerprints[2] != second.Fingerprints[2] {
		t.Fatal("changed account baseline did not invalidate exactly its own fingerprint")
	}
}

func TestRiskPreparedGlobalFailureExplainsFailureOnlyAccountFindings(t *testing.T) {
	service := riskTestService()
	service.config.NetworkHistoryComplete = true
	state := service.userState()
	state.initialized = true
	config := defaultRiskConfig()
	config.WindowSeconds, config.MinRequests, config.ReviewRules.ModelMinCalls = 100, 2, 2
	events := []networkEvent{}
	for id := int64(1); id <= 3; id++ {
		state.demo[id] = managedUserRecord{ID: id, Status: 1, Role: 1}
		for index := 0; index < 8; index++ {
			at, result := int64(920), "failure"
			if index < 2 {
				at, result = 850, "success"
			}
			events = append(events, networkEvent{
				ID: fmt.Sprintf("%d-%d", id, index), Source: networkSourceCall, UserID: id,
				TokenID: id, OccurredAt: at, Result: result, IP: fmt.Sprintf("8.8.8.%d", id),
				Metadata: map[string]string{"model": "outage-model", "channel_id": "9"},
			})
		}
	}
	assessment := evaluateRiskEvents(1, 900, 1000, config, events)
	if len(assessment.Findings) != 2 {
		t.Fatalf("fixture lacks a genuine per-account failure spike: %+v", assessment.Findings)
	}
	prepared, err := service.prepareRiskScanEvidence(context.Background(), config, []int64{1, 2, 3}, 1000,
		newRiskEventSnapshot(events, nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := service.enrichRiskPreparedAssessment(context.Background(), &assessment, config, prepared); err != nil {
		t.Fatal(err)
	}
	if len(assessment.GlobalFailures) != 2 || len(assessment.Findings) != 0 ||
		assessment.Score != 0 || assessment.Features.FailedCalls != 6 || assessment.AutoEligible {
		t.Fatalf("shared model/channel outage remained account abuse or discarded observations: %+v", assessment)
	}
}

type riskEvidenceTestDatabase struct {
	mu          sync.Mutex
	users       []managedUserRecord
	reviews     map[string]json.RawMessage
	userReads   int
	reviewReads int
}

type riskEvidenceTestConnector struct{ state *riskEvidenceTestDatabase }
type riskEvidenceTestDriver struct{}
type riskEvidenceTestConn struct{ state *riskEvidenceTestDatabase }

func (connector riskEvidenceTestConnector) Connect(context.Context) (driver.Conn, error) {
	return &riskEvidenceTestConn{state: connector.state}, nil
}
func (riskEvidenceTestConnector) Driver() driver.Driver { return riskEvidenceTestDriver{} }
func (riskEvidenceTestDriver) Open(string) (driver.Conn, error) {
	return nil, errors.New("connector required")
}
func (*riskEvidenceTestConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("prepared statement is unexpected")
}
func (*riskEvidenceTestConn) Close() error { return nil }
func (*riskEvidenceTestConn) Begin() (driver.Tx, error) {
	return nil, errors.New("source writes are unexpected")
}
func (conn *riskEvidenceTestConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	conn.state.mu.Lock()
	defer conn.state.mu.Unlock()
	if strings.HasPrefix(query, "SELECT deleted_at FROM users WHERE 1 = 0") {
		return &managedUserTestRows{columns: []string{"deleted_at"}}, nil
	}
	if strings.HasPrefix(query, "SELECT id FROM users WHERE status = 1 AND role < 10") {
		wanted := map[int64]bool{}
		for _, arg := range args {
			if id, ok := arg.Value.(int64); ok {
				wanted[id] = true
			}
		}
		rows := &managedUserTestRows{columns: []string{"id"}}
		for _, user := range conn.state.users {
			if wanted[user.ID] && user.Status == 1 && user.Role < 10 && !user.deletedAtKnown {
				rows.values = append(rows.values, []driver.Value{user.ID})
			}
		}
		return rows, nil
	}
	if strings.Contains(query, "FROM users") {
		columns := []string{"id", "username", "display_name", "email", "role", "status", "group", "quota",
			"used_quota", "request_count", "created_at", "last_login_at", "inviter_id", "auth_version", "remark", "deleted_at"}
		if strings.Contains(query, "WHERE 1 = 0") {
			return &managedUserTestRows{columns: columns}, nil
		}
		conn.state.userReads++
		if !strings.Contains(query, "deleted_at IS NULL") || !strings.Contains(query, "auth_version") {
			return nil, errors.New("existing account safety adapter was bypassed")
		}
		rows := &managedUserTestRows{columns: columns[:15]}
		for _, user := range conn.state.users {
			if user.deletedAtKnown {
				continue
			}
			rows.values = append(rows.values, []driver.Value{user.ID, user.Username, user.DisplayName, user.Email,
				user.Role, user.Status, user.Group, user.Quota, user.UsedQuota, user.RequestCount,
				user.CreatedAt, user.LastLoginAt, user.InviterID, user.AuthVersion, user.Remark})
		}
		return rows, nil
	}
	if strings.Contains(query, "FROM siteadmin_risk_state") && strings.Contains(query, "state_key IN (") {
		conn.state.reviewReads++
		rows := &managedUserTestRows{columns: []string{"state_key", "payload"}}
		for _, arg := range args {
			key, ok := arg.Value.(string)
			if !ok {
				return nil, errors.New("invalid review key")
			}
			if payload := conn.state.reviews[key]; payload != nil {
				rows.values = append(rows.values, []driver.Value{key, []byte(payload)})
			}
		}
		return rows, nil
	}
	return nil, fmt.Errorf("unexpected evidence query: %s", query)
}

func TestRiskPreparedThousandAccountsUseBoundedDatabaseReadsAndExcludeDeletedRelations(t *testing.T) {
	for _, dialect := range []string{"postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			database := &riskEvidenceTestDatabase{reviews: map[string]json.RawMessage{}}
			ids, events := []int64{}, []networkEvent{}
			for id := int64(1); id <= 1200; id++ {
				ids = append(ids, id)
				database.users = append(database.users, managedUserRecord{
					ID: id, Username: fmt.Sprintf("user-%d", id), Status: 1, Role: 1, AuthVersion: id,
				})
				events = append(events, matrixTestEvent(fmt.Sprintf("current-%d", id), networkSourceCall, id, 920, "8.8.8.8", id))
			}
			database.users = append(database.users, managedUserRecord{ID: 1201, Status: 1, Role: 1, deletedAtKnown: true})
			events = append(events,
				matrixTestEvent("deleted-token", networkSourceCall, 1201, 920, "1.1.1.1", 1))
			review := riskReviewRecord{ID: "current-review", UserID: 1200, AssessmentID: "saved", Status: "watching"}
			database.reviews["review:user:1200"], _ = json.Marshal(review)
			db := sql.OpenDB(riskEvidenceTestConnector{state: database})
			t.Cleanup(func() { _ = db.Close() })
			service := &dashboardService{
				config: Config{Mode: "live"}, management: queryDB{db: db, driver: dialect},
				now: func() time.Time { return time.Unix(1000, 0) },
			}
			storage := riskTestService()
			storage.config.NetworkHistoryComplete = true
			service.network = storage.network
			service.risk = newRiskControlStore(service)
			service.risk.ready = true
			config := defaultRiskConfig()
			config.WindowSeconds = 100
			prepared, err := service.prepareRiskScanEvidence(context.Background(), config, ids, 1000, newRiskEventSnapshot(events, nil))
			if err != nil {
				t.Fatal(err)
			}
			if len(prepared.Users) != 1200 || prepared.Users[1200].AuthVersion != 1200 ||
				!prepared.Users[1200].AuthVersionKnown || prepared.Reviews[1200] == nil ||
				prepared.Reviews[1200].Status != "watching" {
				t.Fatalf("batched preparation lost adapter fields or current review: users=%d review=%+v", len(prepared.Users), prepared.Reviews[1200])
			}
			if database.userReads != 1 || database.reviewReads != 6 {
				t.Fatalf("thousand-account preparation used unbounded database reads: users=%d reviews=%d", database.userReads, database.reviewReads)
			}
			for _, group := range prepared.Groups {
				for _, id := range group {
					if id == 1201 {
						t.Fatal("soft-deleted account remained a direct relationship member")
					}
				}
			}
		})
	}
}

func TestRiskPreparedGroupsRemainDirectAndInvalidateCanonicalMembership(t *testing.T) {
	service := riskTestService()
	service.config.NetworkHistoryComplete = true
	state := service.userState()
	state.initialized = true
	for id := int64(1); id <= 4; id++ {
		state.demo[id] = managedUserRecord{ID: id, Status: 1, Role: 1}
	}
	config := defaultRiskConfig()
	config.WindowSeconds = 100
	events := []networkEvent{
		matrixTestEvent("token-1", networkSourceCall, 1, 920, "8.8.8.1", 9),
		matrixTestEvent("token-2", networkSourceCall, 2, 920, "8.8.8.2", 9),
		matrixTestEvent("login-2", networkSourceLogin, 2, 920, "1.1.1.1", 0),
		matrixTestEvent("login-3", networkSourceLogin, 3, 920, "1.1.1.1", 0),
		matrixTestEvent("isolated-4", networkSourceCall, 4, 920, "8.8.8.4", 4),
	}
	first, err := service.prepareRiskScanEvidence(context.Background(), config, []int64{1, 2, 3, 4}, 1000, newRiskEventSnapshot(events, nil))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(first.Groups, [][]int64{{1, 2}, {2, 3}}) {
		t.Fatalf("overlapping direct sets became a transitive identity: %+v", first.Groups)
	}
	events = append(events, matrixTestEvent("token-3", networkSourceCall, 3, 920, "8.8.8.3", 9))
	second, err := service.prepareRiskScanEvidence(context.Background(), config, []int64{1, 2, 3, 4}, 1001, newRiskEventSnapshot(events, nil))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{1, 2, 3} {
		if first.Fingerprints[id] == second.Fingerprints[id] {
			t.Fatalf("changed direct membership did not invalidate member %d", id)
		}
	}
	if first.Fingerprints[4] != second.Fingerprints[4] {
		t.Fatal("unrelated direct membership invalidated an isolated account")
	}
}

func TestRiskPreparedManualReviewAppliesOnlyToSameRuleEvidence(t *testing.T) {
	service := riskTestService()
	service.config.NetworkHistoryComplete = true
	state := service.userState()
	state.initialized = true
	state.demo[1] = managedUserRecord{ID: 1, Status: 1, Role: 1}
	config := defaultRiskConfig()
	config.WindowSeconds = 100
	events := []networkEvent{matrixTestEvent("current", networkSourceCall, 1, 920, "8.8.8.8", 1)}
	prepare := func(events []networkEvent, end int64) *riskPreparedScanEvidence {
		t.Helper()
		prepared, err := service.prepareRiskScanEvidence(context.Background(), config, []int64{1}, end, newRiskEventSnapshot(events, nil))
		if err != nil {
			t.Fatal(err)
		}
		return prepared
	}
	before := prepare(events, 1000)
	review := riskReviewRecord{
		ID: "review", UserID: 1, AssessmentID: "earlier-assessment", Status: "false_positive",
		Reason: "private review text", RuleVersion: config.Version, DetectionRevision: riskDetectionRevision,
		RulesFingerprint: before.RulesFingerprints[1],
	}
	if err := service.risk.put(context.Background(), "review:user:1", review); err != nil {
		t.Fatal(err)
	}
	after := prepare(events, 1001)
	assessment := evaluateRiskEvents(1, 901, 1001, config, events)
	assessment.ID = "later-assessment"
	if err := service.enrichRiskPreparedAssessment(context.Background(), &assessment, config, after); err != nil {
		t.Fatal(err)
	}
	if assessment.Review == nil || assessment.Review.Status != "false_positive" ||
		assessment.LatestReview == nil || before.Fingerprints[1] == after.Fingerprints[1] {
		t.Fatalf("same-evidence review was lost or failed to invalidate cached AI: %+v", assessment)
	}
	changed := append(append([]networkEvent(nil), events...),
		matrixTestEvent("new-evidence", networkSourceCall, 1, 930, "8.8.8.8", 1))
	newEvidence := prepare(changed, 1001)
	assessment = evaluateRiskEvents(1, 901, 1001, config, changed)
	assessment.ID = "new-evidence-assessment"
	if err := service.enrichRiskPreparedAssessment(context.Background(), &assessment, config, newEvidence); err != nil {
		t.Fatal(err)
	}
	if assessment.Review != nil || assessment.LatestReview == nil || assessment.LatestReview.Status != "false_positive" {
		t.Fatal("old false-positive review silently approved different account evidence")
	}
}

func TestRiskPreparedGlobalFailurePreservesIndependentBurstAndSafetyGuards(t *testing.T) {
	service := riskTestService()
	service.config.NetworkHistoryComplete = true
	state := service.userState()
	state.initialized = true
	config := defaultRiskConfig()
	config.WindowSeconds, config.MinRequests, config.ReviewRules.ModelMinCalls = 100, 2, 2
	config.MaxRequestsPerMinute = 5
	events := []networkEvent{}
	for id := int64(1); id <= 3; id++ {
		state.demo[id] = managedUserRecord{ID: id, Status: 1, Role: 1}
		for index := 0; index < 8; index++ {
			at, result := int64(920), "failure"
			if index < 2 {
				at, result = 850, "success"
			}
			events = append(events, networkEvent{
				ID: fmt.Sprintf("%d-%d", id, index), Source: networkSourceCall, UserID: id, TokenID: id,
				OccurredAt: at, Result: result, IP: fmt.Sprintf("8.8.%d.%d", id, index%3+1),
				Metadata: map[string]string{"model": "shared-outage", "channel_id": "5"},
			})
		}
	}
	prepared, err := service.prepareRiskScanEvidence(context.Background(), config, []int64{1, 2, 3}, 1000, newRiskEventSnapshot(events, nil))
	if err != nil {
		t.Fatal(err)
	}
	for _, guard := range []string{"none", "history", "administrator"} {
		t.Run(guard, func(t *testing.T) {
			assessment := evaluateRiskEvents(1, 900, 1000, config, events)
			if !assessment.AutoEligible {
				t.Fatal("fixture lacks independent deterministic token burst")
			}
			if guard == "history" {
				assessment.AutoEligible, assessment.ProposedAction = false, "review"
			}
			if guard == "administrator" {
				assessment.Whitelisted, assessment.AutoEligible, assessment.ProposedAction = true, false, "observe"
			}
			if err := service.enrichRiskPreparedAssessment(context.Background(), &assessment, config, prepared); err != nil {
				t.Fatal(err)
			}
			if len(assessment.Findings) != 1 || assessment.Findings[0].ID != "token_fanout_with_burst" || assessment.Score != 80 {
				t.Fatalf("shared outage hid independent deterministic evidence: %+v", assessment)
			}
			if guard == "none" && (!assessment.AutoEligible || assessment.ProposedAction != "ban") {
				t.Fatal("shared outage removed independent deterministic eligibility")
			}
			if guard != "none" && (assessment.AutoEligible || assessment.ProposedAction == "ban") {
				t.Fatalf("shared outage finalization bypassed the %s guard", guard)
			}
		})
	}
}

func TestRiskPreparedGlobalFaultContextFlowsThroughExplicitAssessmentHTTP(t *testing.T) {
	h := newRiskLinkageHarness(t)
	config := defaultRiskConfig()
	config.WindowSeconds, config.MinRequests, config.ReviewRules.ModelMinCalls = 100, 2, 2
	h.saveDetection(config)
	for id := int64(101); id <= 103; id++ {
		for index := 0; index < 8; index++ {
			at, result := h.now-20, "failure"
			if index < 2 {
				at, result = h.now-120, "success"
			}
			if err := h.service.network.Add(t.Context(), networkEvent{
				ID: fmt.Sprintf("http-fault-%d-%d", id, index), Source: networkSourceCall, UserID: id,
				TokenID: id, OccurredAt: at, Result: result, IP: fmt.Sprintf("8.8.8.%d", id),
				Metadata: map[string]string{"model": "shared-outage", "channel_id": "5"},
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	var assessment riskAssessment
	riskLinkageDecode(t, h.call(http.MethodPost, "/api/risk/assess", map[string]any{"user_id": 101}, http.StatusOK), &assessment)
	if assessment.Level != "low" || len(assessment.Findings) != 0 || len(assessment.GlobalFailures) != 2 {
		t.Fatalf("explicit assessment skipped prepared outage context: %+v", assessment)
	}
	h.noDispatch()
}

func TestRiskPreparedNewEvidenceReopensReviewedCandidateAndNotificationHTTP(t *testing.T) {
	h := newRiskLinkageHarness(t)
	database := &riskEvidenceTestDatabase{
		users: []managedUserRecord{{ID: 101, Username: "fixture", Status: 1, Role: 1}},
	}
	db := sql.OpenDB(riskEvidenceTestConnector{state: database})
	t.Cleanup(func() { _ = db.Close() })
	h.service.management = queryDB{db: db, driver: "postgres"}
	h.seedBurst()
	high := h.assess("high")
	h.call(http.MethodPut, "/api/risk/users/101/review", map[string]any{
		"assessment_id": high.ID, "status": "false_positive", "reason": "verified shared enterprise gateway",
	}, http.StatusOK)
	h.now++
	h.assess("high")
	var candidates struct {
		Items []riskAssessment `json:"items"`
		Total int              `json:"total"`
	}
	riskLinkageDecode(t, h.call(http.MethodGet, "/api/risk/candidates", nil, http.StatusOK), &candidates)
	if candidates.Total != 0 {
		t.Fatalf("same-evidence manual false positive returned to the candidate queue: %+v", candidates.Items)
	}
	if err := h.service.network.Add(t.Context(), networkEvent{
		ID: "changed-account-evidence", Source: networkSourceCall, UserID: 101, TokenID: 7,
		OccurredAt: h.now - 10, IP: "8.8.8.1", Result: "success",
	}); err != nil {
		t.Fatal(err)
	}
	h.now++
	changed := h.assess("high")
	if changed.Review != nil || changed.LatestReview == nil || changed.LatestReview.Status != "false_positive" {
		t.Fatal("new evidence incorrectly inherited the previous false-positive decision")
	}
	riskLinkageDecode(t, h.call(http.MethodGet, "/api/risk/candidates", nil, http.StatusOK), &candidates)
	if candidates.Total != 1 || len(candidates.Items) != 1 || candidates.Items[0].ID != changed.ID {
		t.Fatalf("new evidence failed to reopen its current candidate: %+v", candidates)
	}
	h.now += 46
	if message := h.dispatch(); !strings.HasPrefix(message.Markdown.Title, "[高风险待复核]") {
		t.Fatalf("new candidate did not produce a fresh risk notification: %s", message.Markdown.Title)
	}
}

func TestRiskPreparedConcurrentReadersKeepExactCountsAndPresentationCaps(t *testing.T) {
	service := riskTestService()
	service.config.NetworkHistoryComplete = true
	state := service.userState()
	state.initialized = true
	config := defaultRiskConfig()
	config.WindowSeconds = 100
	ids, events := []int64{}, []networkEvent{}
	for id := int64(1); id <= 1200; id++ {
		state.demo[id] = managedUserRecord{ID: id, Status: 1, Role: 1}
		ids = append(ids, id)
		events = append(events, matrixTestEvent(fmt.Sprintf("large-%d", id), networkSourceCall, id, 920, "8.8.8.8", 77))
	}
	for index := 0; index < 24; index++ {
		for _, id := range []int64{int64(index + 1), 1200} {
			event := matrixTestEvent(fmt.Sprintf("browser-%d-%d", index, id), networkSourceLogin, id, 920, "1.1.1.1", 0)
			event.BrowserID = fmt.Sprintf("real-browser-%d", index)
			events = append(events, event)
		}
	}
	snapshot := newRiskEventSnapshot(events, nil)
	prepared, err := service.prepareRiskScanEvidence(context.Background(), config, ids, 1000, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	failures := make(chan error, 64)
	var readers sync.WaitGroup
	for reader := 0; reader < 64; reader++ {
		readers.Add(1)
		go func(index int) {
			defer readers.Done()
			start := int64(800 + index%3)
			if _, err := snapshot.historyCompleteFor(context.Background(), service.network, start); err != nil {
				failures <- err
				return
			}
			_ = snapshot.relatedIndex(start+100, start+200)
			assessment, err := service.riskRuleAssessment(context.Background(), 1200, config,
				fmt.Sprintf("parallel-%d", index), 1000, snapshot, prepared)
			if err != nil {
				failures <- err
				return
			}
			if len(assessment.RelatedEvidence) != 10 || !assessment.RelatedEvidenceTruncated ||
				assessment.EvidenceFingerprint != prepared.Fingerprints[1200] {
				failures <- errors.New("parallel assessment lost evidence bounds or fingerprint")
				return
			}
			found := false
			for _, evidence := range assessment.RelatedEvidence {
				if evidence.Type != "shared_token" {
					continue
				}
				found = true
				present := false
				for _, id := range evidence.UserIDs {
					present = present || id == 1200
				}
				if evidence.TotalUsers != 1200 || len(evidence.UserIDs) != 20 || !evidence.Truncated || !present {
					failures <- errors.New("bounded presentation changed exact membership or dropped assessed account")
				}
			}
			if !found {
				failures <- errors.New("bounded presentation dropped strong shared-token evidence")
			}
		}(reader)
	}
	readers.Wait()
	close(failures)
	for err := range failures {
		t.Error(err)
	}
	if len(prepared.Groups) != 26 {
		t.Fatalf("parallel readers changed immutable direct member sets: %d", len(prepared.Groups))
	}
}

func TestRiskPreparedFingerprintSeparatesProviderFromRulesAndCoverage(t *testing.T) {
	service := riskTestService()
	service.config.NetworkHistoryComplete = true
	state := service.userState()
	state.initialized = true
	state.demo[1] = managedUserRecord{ID: 1, Status: 1, Role: 1, AuthVersion: 1, AuthVersionKnown: true}
	config := defaultRiskConfig()
	config.WindowSeconds = 100
	events := []networkEvent{matrixTestEvent("current", networkSourceCall, 1, 920, "8.8.8.8", 1)}
	prepare := func(config riskConfig) *riskPreparedScanEvidence {
		t.Helper()
		evidence, err := service.prepareRiskScanEvidence(context.Background(), config, []int64{1}, 1000, newRiskEventSnapshot(events, nil))
		if err != nil {
			t.Fatal(err)
		}
		return evidence
	}
	initial := prepare(config)
	provider := config
	provider.AI.Enabled, provider.AI.Model, provider.AI.APIKey = true, "different-provider-model", "different-key"
	if got := prepare(provider); got.Fingerprints[1] != initial.Fingerprints[1] {
		t.Fatal("provider-specific configuration leaked into provider-independent account evidence")
	}
	user := state.demo[1]
	user.AuthVersion++
	state.demo[1] = user
	if got := prepare(config); got.Fingerprints[1] == initial.Fingerprints[1] {
		t.Fatal("authentication-version change reused stale account evidence")
	}
	state.demo[1] = managedUserRecord{ID: 1, Status: 1, Role: 1, AuthVersion: 1, AuthVersionKnown: true}
	service.config.NetworkHistoryComplete = false
	if got := prepare(config); got.Fingerprints[1] == initial.Fingerprints[1] {
		t.Fatal("changed coverage reused stale account evidence")
	}
}

func TestRiskPreparedRulesModePreservesSameEvidenceManualReview(t *testing.T) {
	service := riskTestService()
	service.config.NetworkHistoryComplete = true
	state := service.userState()
	state.initialized = true
	state.demo[1] = managedUserRecord{ID: 1, Status: 1, Role: 1}
	config := defaultRiskConfig()
	config.Enabled, config.AutoExecute, config.DryRun = true, true, false
	config.WindowSeconds, config.MinRequests, config.MaxRequestsPerMinute = 100, 2, 5
	events := []networkEvent{}
	for index := 0; index < 8; index++ {
		at := int64(920)
		if index < 2 {
			at = 850
		}
		events = append(events, matrixTestEvent(fmt.Sprintf("mode-%d", index), networkSourceCall, 1, at,
			fmt.Sprintf("8.8.8.%d", index%3+1), 7))
	}
	original, err := service.prepareRiskScanEvidence(context.Background(), config, []int64{1}, 1000, newRiskEventSnapshot(events, nil))
	if err != nil {
		t.Fatal(err)
	}
	review := riskReviewRecord{
		ID: "same-evidence-review", UserID: 1, AssessmentID: "original-assessment", Status: "false_positive",
		RuleVersion: config.Version, DetectionRevision: riskDetectionRevision, RulesFingerprint: original.RulesFingerprints[1],
	}
	if err := service.risk.put(context.Background(), "review:user:1", review); err != nil {
		t.Fatal(err)
	}
	rulesConfig := config
	rulesConfig.Enabled, rulesConfig.AutoExecute, rulesConfig.DryRun = false, false, true
	snapshot := newRiskEventSnapshot(events, nil)
	prepared, err := service.prepareRiskScanEvidence(context.Background(), rulesConfig, []int64{1}, 1001, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	assessment, err := service.riskRuleAssessment(context.Background(), 1, rulesConfig, "rules-assessment", 1001, snapshot, prepared)
	if err != nil {
		t.Fatal(err)
	}
	if prepared.RulesFingerprints[1] != original.RulesFingerprints[1] ||
		assessment.Review == nil || assessment.Review.Status != "false_positive" ||
		assessment.AutoEligible || assessment.ProposedAction != "observe" {
		t.Fatalf("execution-only mode flags reopened identical reviewed evidence: %+v", assessment)
	}
}

func TestRiskPreparedExternalUserHookOmitsMissingAccountsWithoutHidingFailures(t *testing.T) {
	service := riskTestService()
	config := defaultRiskConfig()
	config.WindowSeconds = 100
	service.risk.readUser = func(_ context.Context, id int64) (riskUserState, error) {
		if id == 2 {
			return riskUserState{}, &managedUserError{Status: http.StatusNotFound, Message: "missing account"}
		}
		return riskUserState{ID: id, Status: 1, Role: 1}, nil
	}
	prepared, err := service.prepareRiskScanEvidence(context.Background(), config, []int64{1, 2, 3}, 1000, newRiskEventSnapshot(nil, nil))
	if err != nil || prepared == nil || len(prepared.Users) != 2 || prepared.Users[3].ID != 3 {
		t.Fatalf("one unavailable account prevented valid accounts from being checked: evidence=%+v err=%v", prepared, err)
	}
	service.risk.readUser = func(context.Context, int64) (riskUserState, error) {
		return riskUserState{}, &managedUserError{Status: http.StatusServiceUnavailable, Message: "database unavailable"}
	}
	if _, err := service.prepareRiskScanEvidence(context.Background(), config, []int64{1}, 1000, newRiskEventSnapshot(nil, nil)); err == nil {
		t.Fatal("a transient account-source failure was hidden as a missing account")
	}
}
