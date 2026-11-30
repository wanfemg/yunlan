package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func riskAIExecutionConfig(endpoint string) riskConfig {
	config := defaultRiskConfig()
	config.AI.Enabled = true
	config.AI.BaseURL = endpoint
	config.AI.APIKey = "local-fixture-key"
	config.AI.Model = "local-fixture-model"
	config.AI.TimeoutSeconds = 1
	config.AI.RequestsPerMinute = 600
	config.AI.BatchSize = 5
	return config
}

func riskAIExecutionItem(id string, userID int64) riskAIReviewItem {
	return riskAIReviewItem{
		ID: id, Fingerprint: "stable-evidence",
		Assessments: []riskAssessment{{
			ID: "assessment-" + id, UserID: userID, RuleVersion: 1,
			DetectionRevision: riskDetectionRevision, HistoryComplete: true,
			HistoryCoverageStart: 100, WindowStart: 200, WindowEnd: 300,
			Features: riskFeatures{Calls: 12, FailedCalls: 8, CallIPs: []string{"198.51.100.7"}},
			Findings: []riskFinding{{ID: "call_failure_rate_spike", Source: "api_call", Score: 30,
				Description: "Never send username alice@example.test or token fixture-secret"}},
			RelatedEvidence: []riskRelatedEvidence{{Type: "shared_token", Source: "api_call", Strength: "strong",
				Key: "fixture-secret", UserIDs: []int64{userID, 985627}, TotalUsers: 2,
				Description: "raw 203.0.113.29 alice@example.test"}},
			Review: &riskReviewRecord{Status: "watch", Reason: "alice@example.test fixture-secret", Operator: "private-operator"},
		}},
	}
}

func riskAIExecutionEnvelope(w http.ResponseWriter, value any) {
	content, _ := json.Marshal(value)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"choices": []any{map[string]any{"message": map[string]any{"content": string(content)}}},
	})
}

func TestRiskAIExecutionReusesEvidenceWithoutSendingPrivateFields(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		body, _ := io.ReadAll(r.Body)
		for _, private := range []string{"198.51.100.7", "203.0.113.29", "alice@example.test", "fixture-secret", "private-operator", "985627", "746283"} {
			if strings.Contains(string(body), private) {
				t.Errorf("private evidence leaked: %s", private)
			}
		}
		riskAIExecutionEnvelope(w, map[string]any{
			"risk_level": "medium", "confidence": .8, "evidence_ids": []string{"call_failure_rate_spike"},
			"reason": "manual review", "recommendation": "review",
		})
	}))
	defer server.Close()
	service := riskTestService()
	config := riskAIExecutionConfig(server.URL)
	first := riskAIExecutionItem("first", 746283)
	var progress []riskAIReviewProgress
	observe := func(value riskAIReviewProgress) error {
		progress = append(progress, value)
		return nil
	}
	if err := service.executeRiskAIReviews(context.Background(), config, []riskAIReviewItem{first}, observe); err != nil {
		t.Fatal(err)
	}
	second := first
	second.ID = "new-job-item"
	second.Assessments = append([]riskAssessment(nil), first.Assessments...)
	second.Assessments[0].ID = "another-assessment"
	second.Assessments[0].WindowStart += 5
	second.Assessments[0].WindowEnd += 5
	if err := service.executeRiskAIReviews(context.Background(), config, []riskAIReviewItem{second}, observe); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 1 {
		t.Fatalf("unchanged evidence repeated network calls: %d", requests.Load())
	}
	requestDeltas, cached, assessed := 0, false, false
	for _, value := range progress {
		requestDeltas += value.Requests
		if value.State == "cached" && value.ItemID == second.ID {
			cached = value.Results[746283].Status == "assessed"
		}
		if value.State == "completed" && value.Results[746283].Status == "assessed" {
			assessed = true
		}
		if value.InputTokens != nil || value.OutputTokens != nil {
			t.Fatal("missing provider usage was fabricated")
		}
	}
	if requestDeltas != 1 || !cached || !assessed {
		t.Fatalf("unexpected progress: request deltas=%d cached=%v assessed=%v: %+v", requestDeltas, cached, assessed, progress)
	}
}

func TestRiskAIExecutionBatchesAccountsWithoutAcceptingCrossAccountResults(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		var request struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil || len(request.Messages) != 2 {
			t.Errorf("invalid provider request: %+v %v", request, err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var input struct {
			Items []struct {
				ItemRef  string               `json:"item_ref"`
				Accounts []riskAIAccountInput `json:"accounts"`
			} `json:"items"`
		}
		if err := json.Unmarshal([]byte(request.Messages[1].Content), &input); err != nil || len(input.Items) != 3 {
			t.Errorf("isolated reviews were not packed: %s, %v", request.Messages[1].Content, err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		firstEvidence := input.Items[0].Accounts[0].Findings[0].ID
		output := make([]any, 0, len(input.Items))
		for index, item := range input.Items {
			account := item.Accounts[0]
			evidence := account.Findings[0].ID
			if index == 2 {
				evidence = firstEvidence
			}
			result := map[string]any{
				"account_ref": account.AccountRef, "risk_level": "medium", "confidence": .8,
				"evidence_ids": []string{evidence}, "reason": "review", "recommendation": "review",
			}
			results := []any{result}
			if index == 1 {
				results = append(results, result)
			}
			output = append(output, map[string]any{"item_ref": item.ItemRef, "results": results})
		}
		riskAIExecutionEnvelope(w, map[string]any{"items": output})
	}))
	defer server.Close()
	service := riskTestService()
	items := []riskAIReviewItem{
		riskAIExecutionItem("valid", 101), riskAIExecutionItem("duplicate", 102), riskAIExecutionItem("cross-account", 103),
	}
	terminal := make(map[string]riskAIReviewProgress)
	err := service.executeRiskAIReviews(context.Background(), riskAIExecutionConfig(server.URL), items, func(progress riskAIReviewProgress) error {
		if progress.State == "completed" || progress.State == "failed" {
			terminal[progress.ItemID] = progress
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 1 || terminal["valid"].State != "completed" || terminal["valid"].Results[101].Status != "assessed" {
		t.Fatalf("valid review was lost or batching failed: requests=%d terminal=%+v", requests.Load(), terminal)
	}
	if terminal["duplicate"].State != "failed" || terminal["duplicate"].Results[102].Status == "assessed" ||
		terminal["cross-account"].State != "failed" || terminal["cross-account"].Results[103].Status == "assessed" {
		t.Fatalf("invalid results escaped account isolation: %+v", terminal)
	}
}

func TestRiskAIExecutionSharesConcurrencyAndRateAcrossExecutions(t *testing.T) {
	var active, peak atomic.Int32
	var timesMu sync.Mutex
	var starts []time.Time
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		current := active.Add(1)
		defer active.Add(-1)
		for previous := peak.Load(); current > previous && !peak.CompareAndSwap(previous, current); previous = peak.Load() {
		}
		timesMu.Lock()
		starts = append(starts, time.Now())
		timesMu.Unlock()
		time.Sleep(250 * time.Millisecond)
		riskAIExecutionEnvelope(w, map[string]any{
			"risk_level": "medium", "confidence": .8, "evidence_ids": []string{"call_failure_rate_spike"},
			"reason": "review", "recommendation": "review",
		})
	}))
	defer server.Close()
	service := riskTestService()
	config := riskAIExecutionConfig(server.URL)
	config.AI.Concurrency, config.AI.BatchSize = 2, 1
	var workers sync.WaitGroup
	for index := 0; index < 3; index++ {
		workers.Add(1)
		go func(index int) {
			defer workers.Done()
			items := []riskAIReviewItem{
				riskAIExecutionItem(fmt.Sprintf("run-%d-a", index), int64(100+index*2)),
				riskAIExecutionItem(fmt.Sprintf("run-%d-b", index), int64(101+index*2)),
			}
			if err := service.executeRiskAIReviews(context.Background(), config, items, nil); err != nil {
				t.Errorf("execute: %v", err)
			}
		}(index)
	}
	workers.Wait()
	if peak.Load() > 2 || peak.Load() < 2 || len(starts) != 6 {
		t.Fatalf("shared concurrency not enforced: peak=%d requests=%d", peak.Load(), len(starts))
	}
	for index := 1; index < len(starts); index++ {
		if elapsed := starts[index].Sub(starts[index-1]); elapsed < 80*time.Millisecond {
			t.Fatalf("shared RPM gate allowed burst: interval=%s", elapsed)
		}
	}
}

func TestRiskAIExecutionCoalescesInFlightEvidenceAcrossJobs(t *testing.T) {
	var requests atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			close(started)
		}
		<-release
		riskAIExecutionEnvelope(w, map[string]any{
			"risk_level": "medium", "confidence": .8, "evidence_ids": []string{"call_failure_rate_spike"},
			"reason": "review", "recommendation": "review",
		})
	}))
	defer server.Close()
	service := riskTestService()
	config := riskAIExecutionConfig(server.URL)
	var workers sync.WaitGroup
	var cached atomic.Int32
	run := func(id string) {
		defer workers.Done()
		item := riskAIExecutionItem(id, 101)
		if err := service.executeRiskAIReviews(context.Background(), config, []riskAIReviewItem{item}, func(progress riskAIReviewProgress) error {
			if progress.State == "cached" {
				cached.Add(1)
			}
			return nil
		}); err != nil {
			t.Errorf("execute %s: %v", id, err)
		}
	}
	workers.Add(1)
	go run("leader")
	<-started
	workers.Add(1)
	go run("another-job")
	time.Sleep(200 * time.Millisecond)
	close(release)
	workers.Wait()
	if requests.Load() != 1 || cached.Load() != 1 {
		t.Fatalf("in-flight evidence duplicated: requests=%d cached=%d", requests.Load(), cached.Load())
	}
}

func TestRiskAIExecutionRetriesTransientFailureAndReportsRealUsage(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			fmt.Fprint(w, "private upstream diagnostic")
			return
		}
		content, _ := json.Marshal(map[string]any{
			"risk_level": "medium", "confidence": .8, "evidence_ids": []string{"call_failure_rate_spike"},
			"reason": "review", "recommendation": "review",
		})
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{"content": string(content)}}},
			"usage":   map[string]any{"prompt_tokens": 7, "completion_tokens": 3},
		})
	}))
	defer server.Close()
	config := riskAIExecutionConfig(server.URL)
	config.AI.RetryLimit = 1
	var requestDeltas, inputTokens, outputTokens int64
	var usageReports int
	state := ""
	service := riskTestService()
	err := service.executeRiskAIReviews(context.Background(), config, []riskAIReviewItem{riskAIExecutionItem("retry", 101)}, func(progress riskAIReviewProgress) error {
		requestDeltas += int64(progress.Requests)
		if progress.UsageReported {
			usageReports++
		}
		if progress.InputTokens != nil {
			inputTokens += *progress.InputTokens
		}
		if progress.OutputTokens != nil {
			outputTokens += *progress.OutputTokens
		}
		if progress.State == "completed" || progress.State == "failed" {
			state = progress.State
			if progress.Requests != 0 {
				t.Error("terminal event counted an extra network request")
			}
		}
		return nil
	})
	if err != nil || requests.Load() != 2 || requestDeltas != 2 || state != "completed" || inputTokens != 0 || outputTokens != 0 || usageReports != 1 {
		t.Fatalf("retry/usage not reported faithfully: err=%v requests=%d deltas=%d state=%s usage=%d/%d", err, requests.Load(), requestDeltas, state, inputTokens, outputTokens)
	}
	err = service.executeRiskAIReviews(context.Background(), config, []riskAIReviewItem{riskAIExecutionItem("known-usage", 102)}, func(progress riskAIReviewProgress) error {
		if progress.InputTokens != nil {
			inputTokens += *progress.InputTokens
		}
		if progress.OutputTokens != nil {
			outputTokens += *progress.OutputTokens
		}
		return nil
	})
	if err != nil || requests.Load() != 3 || inputTokens != 7 || outputTokens != 3 {
		t.Fatalf("real single-attempt usage was not preserved: err=%v requests=%d usage=%d/%d", err, requests.Load(), inputTokens, outputTokens)
	}
}

func riskAIExecutionReplyForBody(w http.ResponseWriter, body []byte) {
	var request struct {
		Messages []struct {
			Content string `json:"content"`
		} `json:"messages"`
	}
	if json.Unmarshal(body, &request) != nil || len(request.Messages) != 2 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var input struct {
		Items []struct {
			ItemRef  string               `json:"item_ref"`
			Accounts []riskAIAccountInput `json:"accounts"`
		} `json:"items"`
	}
	if json.Unmarshal([]byte(request.Messages[1].Content), &input) != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if len(input.Items) == 0 {
		var account riskAIAccountInput
		_ = json.Unmarshal([]byte(request.Messages[1].Content), &account)
		evidence := []string{}
		for _, finding := range account.Findings {
			evidence = append(evidence, finding.ID)
		}
		result := map[string]any{
			"risk_level": "medium", "confidence": .8, "evidence_ids": evidence,
			"reason": "review", "recommendation": "review",
		}
		if multi := riskAIExecutionFixtureMultiAccount(account); multi != nil {
			result["multi_account"] = multi
		}
		riskAIExecutionEnvelope(w, result)
		return
	}
	output := make([]any, 0, len(input.Items))
	for _, item := range input.Items {
		results := make([]any, 0, len(item.Accounts))
		for _, account := range item.Accounts {
			evidence := []string{}
			for _, finding := range account.Findings {
				evidence = append(evidence, finding.ID)
			}
			result := map[string]any{
				"account_ref": account.AccountRef, "risk_level": "medium", "confidence": .8,
				"evidence_ids": evidence, "reason": "review", "recommendation": "review",
			}
			if multi := riskAIExecutionFixtureMultiAccount(account); multi != nil {
				result["multi_account"] = multi
			}
			results = append(results, result)
		}
		output = append(output, map[string]any{"item_ref": item.ItemRef, "results": results})
	}
	riskAIExecutionEnvelope(w, map[string]any{"items": output})
}

func riskAIExecutionFixtureMultiAccount(account riskAIAccountInput) *riskAIMultiAccountResult {
	if len(account.MultiAccountEvidence) == 0 {
		return nil
	}
	evidence := make([]string, 0, len(account.MultiAccountEvidence))
	for _, relation := range account.MultiAccountEvidence {
		evidence = append(evidence, relation.EvidenceID)
	}
	return &riskAIMultiAccountResult{
		Verdict: "insufficient", Confidence: .6, EvidenceIDs: evidence, Reason: "Manual verification is required.",
	}
}

func TestRiskAIExecutionPacksWithinConfiguredInputAndOutputBudgets(t *testing.T) {
	var requests, completed atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		body, _ := io.ReadAll(r.Body)
		if len(body) > 4000 {
			t.Errorf("request exceeded input budget: %d bytes", len(body))
		}
		var request struct {
			MaxTokens int `json:"max_tokens"`
		}
		_ = json.Unmarshal(body, &request)
		if request.MaxTokens != 400 {
			t.Errorf("output budget not enforced: %d", request.MaxTokens)
		}
		riskAIExecutionReplyForBody(w, body)
	}))
	defer server.Close()
	config := riskAIExecutionConfig(server.URL)
	config.AI.MaxInputBytes, config.AI.MaxOutputTokens = 4000, 400
	items := make([]riskAIReviewItem, 0, 7)
	for index := 0; index < 7; index++ {
		items = append(items, riskAIExecutionItem(fmt.Sprintf("budget-%d", index), int64(100+index)))
	}
	err := riskTestService().executeRiskAIReviews(context.Background(), config, items, func(progress riskAIReviewProgress) error {
		if progress.State == "completed" {
			completed.Add(1)
		}
		return nil
	})
	if err != nil || completed.Load() != 7 || requests.Load() < 3 {
		t.Fatalf("budgeted packing dropped accounts: err=%v completed=%d requests=%d", err, completed.Load(), requests.Load())
	}
}

func TestRiskAIExecutionRejectsResponsesBeyondOutputBudgetWithoutRetry(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		content, _ := json.Marshal(map[string]any{
			"risk_level": "medium", "confidence": .8, "evidence_ids": []string{"call_failure_rate_spike"},
			"reason": "review", "recommendation": "review",
		})
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{"content": string(content)}}},
			"padding": strings.Repeat("x", 40000),
		})
	}))
	defer server.Close()
	config := riskAIExecutionConfig(server.URL)
	config.AI.MaxOutputTokens, config.AI.RetryLimit = 400, 2
	state := ""
	err := riskTestService().executeRiskAIReviews(context.Background(), config, []riskAIReviewItem{riskAIExecutionItem("output", 101)}, func(progress riskAIReviewProgress) error {
		state = progress.State
		return nil
	})
	if err != nil || requests.Load() != 1 || state != "failed" {
		t.Fatalf("oversized output accepted or blindly retried: err=%v requests=%d state=%s", err, requests.Load(), state)
	}
}

func TestRiskAIExecutionCacheTracksMembersButNotSlidingJobContext(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		body, _ := io.ReadAll(r.Body)
		riskAIExecutionReplyForBody(w, body)
	}))
	defer server.Close()
	service := riskTestService()
	config := riskAIExecutionConfig(server.URL)
	item := riskAIExecutionItem("original", 101)
	run := func(item riskAIReviewItem, config riskConfig) {
		t.Helper()
		if err := service.executeRiskAIReviews(context.Background(), config, []riskAIReviewItem{item}, nil); err != nil {
			t.Fatal(err)
		}
	}
	run(item, config)
	item.ID = "another-job"
	item.Assessments[0].ID = "different-assessment-id"
	item.Assessments[0].WindowStart += 10
	item.Assessments[0].WindowEnd += 10
	item.Assessments[0].HistoryCoverageStart += 10
	item.Assessments[0].CreatedAt += 10
	run(item, config)
	if requests.Load() != 1 {
		t.Fatalf("sliding execution context invalidated stable evidence: %d", requests.Load())
	}
	item.Assessments[0].RelatedEvidence[0].UserIDs = []int64{101, 999}
	run(item, config)
	if requests.Load() != 2 {
		t.Fatalf("changed relation members reused old account evidence: %d", requests.Load())
	}
	item.Assessments[0].UserID = 888
	var last riskAIReviewProgress
	if err := service.executeRiskAIReviews(context.Background(), config, []riskAIReviewItem{item}, func(progress riskAIReviewProgress) error {
		last = progress
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 3 || last.Results[888].Status != "assessed" || last.Results[101].Status != "" {
		t.Fatalf("new account received an old account binding: requests=%d result=%+v", requests.Load(), last)
	}
}

func TestRiskAIExecutionBoundsRetryAttempts(t *testing.T) {
	for _, test := range []struct {
		name      string
		status    int
		retries   int
		wantCalls int32
	}{
		{"server-error", http.StatusServiceUnavailable, 2, 3},
		{"client-error", http.StatusBadRequest, 2, 1},
		{"timeout", 0, 1, 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if test.status == 0 {
					_, _ = io.Copy(io.Discard, r.Body)
					<-r.Context().Done()
					return
				}
				w.WriteHeader(test.status)
				fmt.Fprint(w, "private upstream error")
			}))
			defer server.Close()
			config := riskAIExecutionConfig(server.URL)
			config.AI.RetryLimit = test.retries
			state, deltas := "", 0
			err := riskTestService().executeRiskAIReviews(context.Background(), config, []riskAIReviewItem{riskAIExecutionItem(test.name, 101)}, func(progress riskAIReviewProgress) error {
				state = progress.State
				deltas += progress.Requests
				for _, result := range progress.Results {
					if strings.Contains(result.Reason, "private") {
						t.Error("upstream diagnostic reached assessment")
					}
				}
				return nil
			})
			if err != nil || requests.Load() != test.wantCalls || deltas != int(test.wantCalls) || state != "failed" {
				t.Fatalf("retry budget violated: err=%v calls=%d deltas=%d state=%s", err, requests.Load(), deltas, state)
			}
		})
	}
}

func TestRiskAIExecutionCancellationStopsHTTPAndReleasesEvidenceLease(t *testing.T) {
	var requests atomic.Int32
	started, aborted := make(chan struct{}), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			_, _ = io.Copy(io.Discard, r.Body)
			close(started)
			<-r.Context().Done()
			close(aborted)
			return
		}
		body, _ := io.ReadAll(r.Body)
		riskAIExecutionReplyForBody(w, body)
	}))
	defer server.Close()
	service := riskTestService()
	config := riskAIExecutionConfig(server.URL)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	item := riskAIExecutionItem("cancel", 101)
	go func() { done <- service.executeRiskAIReviews(ctx, config, []riskAIReviewItem{item}, nil) }()
	<-started
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancellation returned %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("executor did not wait for cancellation promptly")
	}
	select {
	case <-aborted:
	case <-time.After(time.Second):
		t.Fatal("provider HTTP request survived cancellation")
	}
	if err := service.executeRiskAIReviews(context.Background(), config, []riskAIReviewItem{item}, nil); err != nil || requests.Load() != 2 {
		t.Fatalf("cancelled item left an active lease: err=%v calls=%d", err, requests.Load())
	}
}

func TestRiskAIExecutionObserverErrorPreventsFurtherNetworkAttempts(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		body, _ := io.ReadAll(r.Body)
		riskAIExecutionReplyForBody(w, body)
	}))
	defer server.Close()
	service := riskTestService()
	config := riskAIExecutionConfig(server.URL)
	config.AI.BatchSize = 1
	expected := errors.New("local progress persistence failed")
	err := service.executeRiskAIReviews(context.Background(), config, []riskAIReviewItem{
		riskAIExecutionItem("failure-a", 101), riskAIExecutionItem("failure-b", 102),
	}, func(riskAIReviewProgress) error { return expected })
	if !errors.Is(err, expected) || requests.Load() != 0 {
		t.Fatalf("observer failure leaked work: err=%v calls=%d", err, requests.Load())
	}
	if err := service.executeRiskAIReviews(context.Background(), config, []riskAIReviewItem{riskAIExecutionItem("retry-observer", 101)}, nil); err != nil || requests.Load() != 1 {
		t.Fatalf("observer failure stranded worker/lease: err=%v calls=%d", err, requests.Load())
	}
}

func TestRiskAIExecutionKeepsValidMembersWhenGroupResponseIsPartial(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&request)
		var input struct {
			Items []struct {
				ItemRef  string               `json:"item_ref"`
				Accounts []riskAIAccountInput `json:"accounts"`
			} `json:"items"`
		}
		_ = json.Unmarshal([]byte(request.Messages[1].Content), &input)
		if len(input.Items) != 1 || len(input.Items[0].Accounts) != 2 {
			t.Errorf("group ownership lost: %+v", input)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		first := input.Items[0].Accounts[0]
		riskAIExecutionEnvelope(w, map[string]any{"items": []any{map[string]any{
			"item_ref": input.Items[0].ItemRef,
			"results": []any{map[string]any{
				"account_ref": first.AccountRef, "risk_level": "medium", "confidence": .8,
				"evidence_ids": []string{first.Findings[0].ID}, "reason": "review", "recommendation": "review",
			}},
		}}})
	}))
	defer server.Close()
	item := riskAIExecutionItem("group", 101)
	item.Assessments = append(item.Assessments, riskAIExecutionItem("member", 102).Assessments[0])
	var terminal riskAIReviewProgress
	err := riskTestService().executeRiskAIReviews(context.Background(), riskAIExecutionConfig(server.URL), []riskAIReviewItem{item}, func(progress riskAIReviewProgress) error {
		terminal = progress
		return nil
	})
	if err != nil || terminal.State != "failed" || terminal.Results[101].Status != "assessed" || terminal.Results[102].Status != "invalid" {
		t.Fatalf("partial group was fanned out or valid member discarded: err=%v result=%+v", err, terminal)
	}
}

func TestRiskAIExecutionRejectsAmbiguousInputItemOwnership(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		body, _ := io.ReadAll(r.Body)
		riskAIExecutionReplyForBody(w, body)
	}))
	defer server.Close()
	err := riskTestService().executeRiskAIReviews(context.Background(), riskAIExecutionConfig(server.URL), []riskAIReviewItem{
		riskAIExecutionItem("same-item-id", 101), riskAIExecutionItem("same-item-id", 102),
	}, nil)
	if err == nil || requests.Load() != 0 {
		t.Fatalf("ambiguous input ownership reached provider: err=%v requests=%d", err, requests.Load())
	}
}

func TestRiskAIExecutionPartitionsCacheByProviderPolicyReviewAndReadFloor(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		body, _ := io.ReadAll(r.Body)
		riskAIExecutionReplyForBody(w, body)
	}))
	defer server.Close()
	for _, test := range []struct {
		name   string
		change func(*dashboardService, *riskConfig, *riskAIReviewItem)
	}{
		{"model", func(_ *dashboardService, config *riskConfig, _ *riskAIReviewItem) { config.AI.Model = "another-model" }},
		{"key", func(_ *dashboardService, config *riskConfig, _ *riskAIReviewItem) {
			config.AI.APIKey = "another-fixture-key"
		}},
		{"provider", func(_ *dashboardService, config *riskConfig, _ *riskAIReviewItem) {
			config.AI.BaseURL += "/another-provider"
		}},
		{"policy", func(_ *dashboardService, config *riskConfig, _ *riskAIReviewItem) { config.Version++ }},
		{"review", func(_ *dashboardService, _ *riskConfig, item *riskAIReviewItem) {
			item.Assessments[0].Review.Status = "confirmed"
		}},
		{"read-floor", func(service *dashboardService, _ *riskConfig, _ *riskAIReviewItem) { service.logReadFloor.Store(150) }},
		{"coverage", func(_ *dashboardService, _ *riskConfig, item *riskAIReviewItem) {
			item.Assessments[0].HistoryComplete = false
		}},
		{"expiry", func(service *dashboardService, _ *riskConfig, _ *riskAIReviewItem) {
			at := service.now().Add(2 * time.Hour)
			service.now = func() time.Time { return at }
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			service := riskTestService()
			config := riskAIExecutionConfig(server.URL)
			item := riskAIExecutionItem(test.name, 101)
			before := requests.Load()
			if err := service.executeRiskAIReviews(context.Background(), config, []riskAIReviewItem{item}, nil); err != nil {
				t.Fatal(err)
			}
			test.change(service, &config, &item)
			if err := service.executeRiskAIReviews(context.Background(), config, []riskAIReviewItem{item}, nil); err != nil {
				t.Fatal(err)
			}
			if requests.Load()-before != 2 {
				t.Fatalf("changed %s reused stale evidence: requests=%d", test.name, requests.Load()-before)
			}
		})
	}
}

func TestRiskAIExecutionCancellationInterruptsRateAndRetryWaits(t *testing.T) {
	for _, mode := range []string{"rate", "backoff"} {
		t.Run(mode, func(t *testing.T) {
			var requests atomic.Int32
			waiting := make(chan struct{})
			var once sync.Once
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if mode == "backoff" {
					w.Header().Set("Retry-After", "2")
					w.WriteHeader(http.StatusTooManyRequests)
					once.Do(func() { close(waiting) })
					return
				}
				body, _ := io.ReadAll(r.Body)
				riskAIExecutionReplyForBody(w, body)
			}))
			defer server.Close()
			config := riskAIExecutionConfig(server.URL)
			config.AI.BatchSize = 1
			if mode == "rate" {
				config.AI.RequestsPerMinute = 1
			} else {
				config.AI.RetryLimit = 2
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				done <- riskTestService().executeRiskAIReviews(ctx, config, []riskAIReviewItem{
					riskAIExecutionItem("wait-a", 101), riskAIExecutionItem("wait-b", 102),
				}, func(progress riskAIReviewProgress) error {
					if mode == "rate" && progress.State == "completed" {
						once.Do(func() { close(waiting) })
					}
					return nil
				})
			}()
			<-waiting
			cancel()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("wait cancellation returned %v", err)
				}
			case <-time.After(time.Second):
				t.Fatal("gate/backoff ignored cancellation")
			}
			if requests.Load() != 1 {
				t.Fatalf("cancelled wait sent extra request: %d", requests.Load())
			}
		})
	}
}

func TestRiskAIExecutionNeverFansFlatResponseAcrossAccounts(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		riskAIExecutionEnvelope(w, map[string]any{
			"risk_level": "high", "confidence": 1, "evidence_ids": []string{}, "reason": "unbound", "recommendation": "ban",
		})
	}))
	defer server.Close()
	group := riskAIExecutionItem("flat-group", 101)
	group.Assessments = append(group.Assessments, riskAIExecutionItem("member", 102).Assessments[0])
	assessed := 0
	err := riskTestService().executeRiskAIReviews(context.Background(), riskAIExecutionConfig(server.URL), []riskAIReviewItem{group}, func(progress riskAIReviewProgress) error {
		for _, result := range progress.Results {
			if result.Status == "assessed" {
				assessed++
			}
		}
		return nil
	})
	if err != nil || assessed != 0 {
		t.Fatalf("unbound result was copied to group members: err=%v assessed=%d", err, assessed)
	}
}

func TestRiskAIExecutionUnknownReviewRemainsFailedAndRetryable(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		riskAIExecutionEnvelope(w, map[string]any{
			"risk_level": "unknown", "confidence": 0, "evidence_ids": []string{}, "reason": "insufficient evidence", "recommendation": "review",
		})
	}))
	defer server.Close()
	service := riskTestService()
	config := riskAIExecutionConfig(server.URL)
	item := riskAIExecutionItem("unknown", 101)
	for attempt := 0; attempt < 2; attempt++ {
		var terminal riskAIReviewProgress
		if err := service.executeRiskAIReviews(context.Background(), config, []riskAIReviewItem{item}, func(progress riskAIReviewProgress) error {
			terminal = progress
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if terminal.State != "failed" || terminal.Results[101].RiskLevel != "unknown" {
			t.Fatalf("unusable review was marked complete or invented: %+v", terminal)
		}
	}
	if requests.Load() != 2 {
		t.Fatalf("unknown review was cached: requests=%d", requests.Load())
	}
}
