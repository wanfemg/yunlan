package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRiskMultiAccountDefaultScanIncludesHistoricalMatrixUsers(t *testing.T) {
	service := riskTestService()
	config := defaultRiskConfig()
	config.AI.BatchSize, config.AI.RetryLimit, config.AI.RequestsPerMinute = 5, 0, 600
	service.risk.readUser = func(_ context.Context, id int64) (riskUserState, error) {
		return riskUserState{ID: id, Status: 1, Role: 1}, nil
	}
	now := service.now().Unix()
	service.now = func() time.Time { return time.Unix(now, 0) }
	for _, id := range []int64{101, 102} {
		if err := service.network.Add(t.Context(), networkEvent{
			ID: fmt.Sprintf("historical-native-%d", id), Source: networkSourceLogin, UserID: id,
			OccurredAt: now - 6*3600, IP: "8.8.8.8", Result: "success",
			Metadata: map[string]string{"ip_source": "newapi_native_login_audit"},
		}); err != nil {
			t.Fatal(err)
		}
	}
	var requests, reviewed atomic.Int32
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		var request struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil || len(request.Messages) != 2 {
			t.Error("invalid provider request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var input struct {
			Items []struct {
				ItemRef  string `json:"item_ref"`
				Accounts []struct {
					AccountRef string `json:"account_ref"`
					Related    []struct {
						ID string `json:"evidence_id"`
					} `json:"multi_account_evidence"`
				} `json:"accounts"`
			} `json:"items"`
		}
		if err := json.Unmarshal([]byte(request.Messages[1].Content), &input); err != nil || len(input.Items) != 1 {
			t.Error("historical matrix members did not form one AI group")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		results := []any{}
		for _, account := range input.Items[0].Accounts {
			refs := []string{}
			for _, evidence := range account.Related {
				refs = append(refs, evidence.ID)
			}
			if len(refs) == 0 {
				t.Error("AI did not receive native login relation evidence")
			}
			reviewed.Add(1)
			results = append(results, map[string]any{
				"account_ref": account.AccountRef, "risk_level": "low", "confidence": .7,
				"evidence_ids": []string{}, "reason": "Shared egress needs review", "recommendation": "observe",
				"multi_account": map[string]any{"verdict": "insufficient", "confidence": .7,
					"evidence_ids": refs, "reason": "One shared public IP does not establish one person"},
			})
		}
		riskAIExecutionEnvelope(w, map[string]any{"items": []any{
			map[string]any{"item_ref": input.Items[0].ItemRef, "results": results},
		}})
	}))
	defer provider.Close()
	config.AI.Enabled, config.AI.BaseURL, config.AI.APIKey, config.AI.Model = true, provider.URL, "fixture-key", "fixture-model"
	if err := service.risk.put(t.Context(), "config", config); err != nil {
		t.Fatal(err)
	}
	var job riskScanJob
	if err := json.Unmarshal(riskScanTestHTTP(t, service, http.MethodPost, "/api/risk/scan",
		map[string]any{}, http.StatusAccepted), &job); err != nil {
		t.Fatal(err)
	}
	if len(job.UserIDs) != 2 || job.UserIDs[0] != 101 || job.UserIDs[1] != 102 {
		t.Fatalf("matrix has two related users from 6 hours ago, default scan scope = %v; want [101 102]", job.UserIDs)
	}
	if job.WindowEnd-job.WindowStart != 3600 {
		t.Fatalf("multi-account scope changed deterministic rule window: %+v", job)
	}
	if err := service.runRiskJob(t.Context(), job.ID); err != nil {
		t.Fatal(err)
	}
	finished := riskScanReadJob(t, service, job.ID)
	if finished.State != "complete" || finished.AIAccounts != 2 || requests.Load() != 1 || reviewed.Load() != 2 {
		t.Fatalf("historical low-score matrix accounts were not reviewed: %+v requests=%d reviewed=%d",
			finished, requests.Load(), reviewed.Load())
	}
	for _, id := range job.UserIDs {
		var assessment riskAssessment
		_, _ = service.risk.get(t.Context(), "assessment:"+riskScanAssessmentID(job.ID, id), &assessment)
		if assessment.Score != 0 || assessment.AutoEligible || assessment.AI.MultiAccount == nil ||
			assessment.AI.MultiAccount.Verdict != "insufficient" {
			t.Fatalf("IP relation must be reviewed without changing rule risk: %+v", assessment)
		}
	}
}

func TestRiskMultiAccountSuspectedReachesCandidatesMatrixAndNotification(t *testing.T) {
	service := riskMultiAccountEvidenceService(101, 102)
	config := defaultRiskConfig()
	config.AutoExecute, config.DryRun = true, false
	config.AI.BatchSize, config.AI.RetryLimit, config.AI.RequestsPerMinute = 5, 0, 600
	service.risk.setUser = func(context.Context, int64, bool, string) error {
		t.Error("AI multi-account suspicion must never authorize an automatic account action")
		return nil
	}
	now := service.now().Unix()
	service.now = func() time.Time { return time.Unix(now, 0) }
	for _, id := range []int64{101, 102} {
		if err := service.network.Add(t.Context(), networkEvent{
			ID: fmt.Sprintf("historical-token-%d", id), Source: networkSourceCall, UserID: id,
			OccurredAt: now - 2*86400, IP: "8.8.8.8", TokenID: 777, Result: "success",
		}); err != nil {
			t.Fatal(err)
		}
	}
	var requests atomic.Int32
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		var request struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil || len(request.Messages) != 2 {
			t.Error("invalid provider input")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var input struct {
			Items []struct {
				ItemRef  string               `json:"item_ref"`
				Accounts []riskAIAccountInput `json:"accounts"`
			} `json:"items"`
		}
		if err := json.Unmarshal([]byte(request.Messages[1].Content), &input); err != nil || len(input.Items) != 1 {
			t.Error("expected direct multi-account group input")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		results := []any{}
		for _, account := range input.Items[0].Accounts {
			refs := []string{}
			for _, evidence := range account.MultiAccountEvidence {
				if evidence.Type == "shared_token" {
					refs = append(refs, evidence.EvidenceID)
				}
			}
			results = append(results, map[string]any{
				"account_ref": account.AccountRef, "risk_level": "low", "confidence": .8,
				"evidence_ids": []string{}, "reason": "No short-window abuse findings", "recommendation": "observe",
				"multi_account": map[string]any{"verdict": "suspected", "confidence": .8,
					"evidence_ids": refs, "reason": "A directly shared token warrants multi-account manual review"},
			})
		}
		riskAIExecutionEnvelope(w, map[string]any{"items": []any{
			map[string]any{"item_ref": input.Items[0].ItemRef, "results": results},
		}})
	}))
	defer provider.Close()
	config.AI.Enabled, config.AI.BaseURL, config.AI.APIKey, config.AI.Model = true, provider.URL, "fixture-key", "fixture-model"
	if err := service.risk.put(t.Context(), "config", config); err != nil {
		t.Fatal(err)
	}
	run := func() riskScanJob {
		t.Helper()
		now++
		var job riskScanJob
		if err := json.Unmarshal(riskScanTestHTTP(t, service, http.MethodPost, "/api/risk/scan",
			map[string]any{"dry_run": false}, http.StatusAccepted), &job); err != nil {
			t.Fatal(err)
		}
		if err := service.runRiskJob(t.Context(), job.ID); err != nil {
			t.Fatal(err)
		}
		return riskScanReadJob(t, service, job.ID)
	}
	first := run()
	if first.State != "complete" || first.AIMultiAccountSuspected != 2 || first.MultiAccountAccounts != 2 || first.Banned != 0 {
		t.Fatalf("multi-account scan counters/actions are wrong: %+v", first)
	}
	var candidates struct {
		Items []riskAssessment `json:"items"`
		Total int              `json:"total"`
	}
	if err := json.Unmarshal(riskScanTestHTTP(t, service, http.MethodGet, "/api/risk/candidates",
		nil, http.StatusOK), &candidates); err != nil {
		t.Fatal(err)
	}
	if candidates.Total != 2 {
		t.Fatalf("AI multi-account suspects with zero rule scores are missing from candidates: %+v", candidates)
	}
	for _, assessment := range candidates.Items {
		if assessment.Score != 0 || assessment.Level != "low" || assessment.ProposedAction != "review" || assessment.AutoEligible {
			t.Fatalf("AI opinion changed deterministic rule risk or automatic eligibility: %+v", assessment)
		}
		event := assessmentRiskNotification(assessment)
		if event.Level != "medium" || !strings.Contains(strings.Join(event.FindingIDs, ","), "ai_multi_account_suspected") {
			t.Fatalf("AI multi-account suspicion did not generate a notification fact: %+v", event)
		}
		message, err := renderRiskNotification(defaultRiskNotificationConfig(), []riskNotificationEvent{event})
		if err != nil || !strings.Contains(message.Text, "疑似一人多号") {
			t.Fatalf("multi-account notification is unclear: %+v %v", message, err)
		}
	}
	assertMatrix := func(status string, cached bool) {
		t.Helper()
		var matrix riskAccountMatrixData
		if err := json.Unmarshal(riskScanTestHTTP(t, service, http.MethodGet, "/api/risk/account-matrix",
			nil, http.StatusOK), &matrix); err != nil {
			t.Fatal(err)
		}
		if len(matrix.Groups) != 1 || matrix.Groups[0].AIReview == nil {
			t.Fatalf("matrix review summaries are missing: %+v", matrix.Groups)
		}
		for _, member := range matrix.Groups[0].Members {
			if member.AIReview == nil || member.AIReview.Status != status || member.AIReview.Cached != cached {
				t.Fatalf("matrix has stale or wrong review status: want %s cached=%t, got %+v", status, cached, member.AIReview)
			}
		}
	}
	assertMatrix("reviewed", false)
	second := run()
	if requests.Load() != 1 || second.AICached != 1 || second.AIMultiAccountSuspected != 2 {
		t.Fatalf("unchanged multi-account group was not cached: requests=%d job=%+v", requests.Load(), second)
	}
	assertMatrix("reviewed", true)
	if err := service.network.Add(t.Context(), networkEvent{
		ID: "peer-new-activity", Source: networkSourceCall, UserID: 101,
		OccurredAt: now - 86400, IP: "9.9.9.9", TokenID: 778, Result: "success",
	}); err != nil {
		t.Fatal(err)
	}
	assertMatrix("pending", false)
	third := run()
	if requests.Load() != 2 || third.AICached != 0 || third.AIAccounts != 2 {
		t.Fatalf("peer activity failed to invalidate group cache: requests=%d job=%+v", requests.Load(), third)
	}
	assertMatrix("reviewed", false)
}

func TestRiskMultiAccountMatrixDoesNotClaimUnsentGroupsReviewed(t *testing.T) {
	ids := []int64{101}
	for id := int64(102); id < 115; id++ {
		ids = append(ids, id)
	}
	service := riskMultiAccountEvidenceService(ids...)
	config := defaultRiskConfig()
	config.AI.Enabled, config.AI.BaseURL, config.AI.APIKey, config.AI.Model = true, "http://127.0.0.1:1", "fixture-key", "fixture-model"
	if err := service.risk.put(t.Context(), "config", config); err != nil {
		t.Fatal(err)
	}
	now := service.now().Unix()
	events := []networkEvent{}
	for _, id := range ids[1:] {
		for _, member := range []int64{101, id} {
			event := matrixTestEvent(fmt.Sprintf("matrix-evidence-%d-%d", id, member),
				networkSourceLogin, member, now-86400+id, fmt.Sprintf("8.8.8.%d", id-100), 0)
			events = append(events, event)
			if err := service.network.Add(t.Context(), event); err != nil {
				t.Fatal(err)
			}
		}
	}
	snapshot := newRiskEventSnapshot(events, nil)
	prepared, err := service.prepareRiskScanEvidence(t.Context(), config, []int64{101}, now, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	assessment, err := service.riskRuleAssessment(t.Context(), 101, config, "partial-matrix-evidence", now, snapshot, prepared)
	if err != nil {
		t.Fatal(err)
	}
	if len(assessment.MultiAccountEvidence) != 10 || !assessment.MultiAccountEvidenceTruncated {
		t.Fatal("fixture must exceed the AI relation presentation limit")
	}
	assessment.AI = riskAIResult{Status: "assessed", RiskLevel: "low", MultiAccount: &riskAIMultiAccountResult{
		Verdict: "insufficient", Confidence: .5, EvidenceIDs: []string{
			riskAIMultiAccountEvidenceID(assessment.MultiAccountEvidence[0]),
		}, Reason: "Shared IP observations are insufficient",
	}}
	if err := service.risk.put(t.Context(), "assessment:"+assessment.ID, assessment); err != nil {
		t.Fatal(err)
	}
	var matrix riskAccountMatrixData
	if err := json.Unmarshal(riskScanTestHTTP(t, service, http.MethodGet, "/api/risk/account-matrix?limit=100",
		nil, http.StatusOK), &matrix); err != nil {
		t.Fatal(err)
	}
	pending, reviewed := 0, 0
	var selected riskAccountMatrixGroup
	for _, group := range matrix.Groups {
		for _, member := range group.Members {
			if member.User.ID != 101 {
				continue
			}
			switch member.AIReview.Status {
			case "pending":
				pending++
				selected = group
			case "reviewed":
				reviewed++
			}
		}
	}
	if reviewed != 10 || pending != 3 {
		t.Fatalf("matrix claimed AI reviewed relation groups it never received: reviewed=%d pending=%d", reviewed, pending)
	}
	selectedMembers := []int64{}
	for _, member := range selected.Members {
		selectedMembers = append(selectedMembers, member.User.ID)
	}
	expectedDigest := sha256.Sum256([]byte(selected.Evidence[0].Type + ":" + selected.Evidence[0].Key))
	expectedKey := riskAIHash([]byte(hex.EncodeToString(expectedDigest[:8])))[:16]
	var checked atomic.Bool
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var request struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(body, &request)
		var input struct {
			Items []struct {
				Accounts []riskAIAccountInput `json:"accounts"`
			} `json:"items"`
		}
		_ = json.Unmarshal([]byte(request.Messages[1].Content), &input)
		for _, item := range input.Items {
			for _, account := range item.Accounts {
				if len(account.MultiAccountEvidence) != 10 {
					continue
				}
				found := false
				for _, evidence := range account.MultiAccountEvidence {
					found = found || evidence.Key == expectedKey
				}
				if !found {
					t.Error("selected matrix group outside the first ten was still omitted from the provider request")
				}
				checked.Store(true)
			}
		}
		riskAIExecutionReplyForBody(w, body)
	}))
	defer provider.Close()
	config.AI.BaseURL = provider.URL
	if err := service.risk.put(t.Context(), "config", config); err != nil {
		t.Fatal(err)
	}
	var job riskScanJob
	if err := json.Unmarshal(riskScanTestHTTP(t, service, http.MethodPost, "/api/risk/scan",
		map[string]any{"mode": "matrix", "group_id": selected.ID, "user_ids": selectedMembers,
			"window_start": matrix.WindowStart, "window_end": now}, http.StatusAccepted), &job); err != nil {
		t.Fatal(err)
	}
	if err := service.runRiskJob(t.Context(), job.ID); err != nil {
		t.Fatal(err)
	}
	if !checked.Load() {
		t.Fatal("selected matrix group did not reach the actual provider")
	}
}

func TestRiskMultiAccountThousandRelatedAccountsAreBatchedAndCached(t *testing.T) {
	service := riskTestService()
	config := defaultRiskConfig()
	config.AI.BatchSize, config.AI.RequestsPerMinute, config.AI.RetryLimit = 5, 600, 0
	service.risk.readUser = func(_ context.Context, id int64) (riskUserState, error) {
		return riskUserState{ID: id, Status: 1, Role: 1}, nil
	}
	now := service.now().Unix()
	service.now = func() time.Time { return time.Unix(now, 0) }
	for id := int64(101); id < 1101; id++ {
		if err := service.network.Add(t.Context(), networkEvent{
			ID: fmt.Sprintf("thousand-related-%d", id), Source: networkSourceLogin, UserID: id,
			OccurredAt: now - 86400, IP: "8.8.8.8", Result: "success",
		}); err != nil {
			t.Fatal(err)
		}
	}
	var requests atomic.Int32
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		riskAIExecutionReplyForBody(w, body)
	}))
	defer provider.Close()
	config.AI.Enabled, config.AI.BaseURL, config.AI.APIKey, config.AI.Model = true, provider.URL, "fixture-key", "fixture-model"
	if err := service.risk.put(t.Context(), "config", config); err != nil {
		t.Fatal(err)
	}
	run := func() riskScanJob {
		t.Helper()
		now++
		job, err := service.createRiskScan(t.Context(), config, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(job.UserIDs) != 1000 {
			t.Fatalf("related-account scope lost users: %d", len(job.UserIDs))
		}
		if err := service.runRiskJob(t.Context(), job.ID); err != nil {
			t.Fatal(err)
		}
		return riskScanReadJob(t, service, job.ID)
	}
	first := run()
	firstRequests := requests.Load()
	if first.State != "complete" || first.AIAccounts != 1000 || first.AIMultiAccountInsufficient != 1000 ||
		first.AISkipped != 0 || firstRequests <= 0 || firstRequests >= 1000 {
		t.Fatalf("thousand-account matrix was skipped or sent serially: requests=%d job=%+v", firstRequests, first)
	}
	second := run()
	if second.State != "complete" || second.AIAccounts != 1000 || second.AICached != 200 || requests.Load() != firstRequests {
		t.Fatalf("unchanged thousand-account matrix was not reused: requests=%d -> %d job=%+v",
			firstRequests, requests.Load(), second)
	}
	t.Logf("1000 related accounts: %d actual local-provider requests; unchanged rescan: 0 additional requests", firstRequests)
}

func TestRiskMultiAccountConfiguredLongWindowReachesAI(t *testing.T) {
	service := riskTestService()
	config := defaultRiskConfig()
	config.MultiAccountWindowSeconds = 90 * 86400
	config.AI.RetryLimit = 0
	service.risk.readUser = func(_ context.Context, id int64) (riskUserState, error) {
		return riskUserState{ID: id, Role: 1, Status: 1}, nil
	}
	for _, id := range []int64{101, 102} {
		if err := service.network.Add(t.Context(), matrixTestEvent(
			fmt.Sprintf("long-window-%d", id), networkSourceLogin, id, service.now().Unix()-60*86400, "8.8.8.8", 0,
		)); err != nil {
			t.Fatal(err)
		}
	}
	var requests atomic.Int32
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		body, _ := io.ReadAll(r.Body)
		riskAIExecutionReplyForBody(w, body)
	}))
	defer provider.Close()
	config.AI.Enabled, config.AI.BaseURL, config.AI.APIKey, config.AI.Model = true, provider.URL, "fixture-key", "fixture-model"
	if err := service.risk.put(t.Context(), "config", config); err != nil {
		t.Fatal(err)
	}
	job, err := service.createRiskScan(t.Context(), config, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.runRiskJob(t.Context(), job.ID); err != nil {
		t.Fatal(err)
	}
	job = riskScanReadJob(t, service, job.ID)
	if requests.Load() != 1 || job.AIAccounts != 2 || job.AISkipped != 0 || job.State != "complete" {
		t.Fatalf("configured 90-day window was silently clipped by rule history read: requests=%d job=%+v", requests.Load(), job)
	}
}

func TestRiskMultiAccountUnavailableAccountIsExcludedFromAI(t *testing.T) {
	service := riskMultiAccountEvidenceService(101, 102)
	state := service.userState()
	user := state.demo[102]
	user.Status = 2
	state.demo[102] = user
	config := defaultRiskConfig()
	config.AI.Enabled = true
	now := service.now().Unix()
	events := []networkEvent{
		matrixTestEvent("inactive-101", networkSourceLogin, 101, now-100, "8.8.8.8", 0),
		matrixTestEvent("inactive-102", networkSourceLogin, 102, now-99, "8.8.8.8", 0),
	}
	snapshot := newRiskEventSnapshot(events, nil)
	prepared, err := service.prepareRiskScanEvidence(t.Context(), config, []int64{101, 102}, now, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{101, 102} {
		assessment, err := service.riskRuleAssessment(t.Context(), id, config, "", now, snapshot, prepared)
		if err != nil {
			t.Fatal(err)
		}
		if selected := riskScanSelectAI("incremental", config, assessment); selected != (id == 101) {
			t.Fatalf("AI exclusion disagrees with matrix account availability: id=%d selected=%t", id, selected)
		}
	}
}
