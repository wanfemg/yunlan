package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
)

func TestRiskScanGroupRetryPreservesMemberResultWithoutPunishment(t *testing.T) {
	service := riskTestService()
	config, ids, _ := seedRiskScanAccounts(t, service, 2)
	config.AutoExecute, config.DryRun = true, false
	var stateMu sync.Mutex
	states := map[int64]riskUserState{
		101: {ID: 101, Role: 1, Status: 1, AuthVersion: 1, AuthVersionKnown: true},
		102: {ID: 102, Role: 1, Status: 1, AuthVersion: 1, AuthVersionKnown: true},
	}
	writes := map[int64]int{}
	service.risk.readUser = func(_ context.Context, id int64) (riskUserState, error) {
		stateMu.Lock()
		defer stateMu.Unlock()
		return states[id], nil
	}
	service.risk.setUser = func(_ context.Context, id int64, enabled bool, _ string) error {
		stateMu.Lock()
		defer stateMu.Unlock()
		state := states[id]
		state.Status = 2
		if enabled {
			state.Status = 1
		}
		state.AuthVersion++
		states[id] = state
		writes[id]++
		return nil
	}
	now := service.now().Unix()
	for _, id := range ids {
		if err := service.network.Add(t.Context(), networkEvent{
			ID: fmt.Sprintf("group-shared-token-%d", id), Source: "api_call",
			UserID: id, TokenID: 777, OccurredAt: now - 20, IP: "8.8.8.8", Result: "success",
		}); err != nil {
			t.Fatal(err)
		}
	}
	var requests atomic.Int32
	var retryCalls int
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		number := requests.Add(1)
		var request struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil || len(request.Messages) != 2 {
			t.Errorf("provider request invalid: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if number == 1 {
			var input struct {
				Items []struct {
					ItemRef  string               `json:"item_ref"`
					Accounts []riskAIAccountInput `json:"accounts"`
				} `json:"items"`
			}
			if err := json.Unmarshal([]byte(request.Messages[1].Content), &input); err != nil ||
				len(input.Items) != 1 || len(input.Items[0].Accounts) != 2 {
				t.Errorf("direct members did not form a group: %s %v", request.Messages[1].Content, err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			first := input.Items[0].Accounts[0]
			evidence := []string{}
			for _, finding := range first.Findings {
				evidence = append(evidence, finding.ID)
			}
			riskAIExecutionEnvelope(w, map[string]any{"items": []any{map[string]any{
				"item_ref": input.Items[0].ItemRef, "results": []any{map[string]any{
					"account_ref": first.AccountRef, "risk_level": "high", "confidence": .9,
					"evidence_ids": evidence, "reason": "review supplied deterministic evidence", "recommendation": "ban",
					"multi_account": riskAIExecutionFixtureMultiAccount(first),
				}},
			}}})
			return
		}
		var account riskAIAccountInput
		if err := json.Unmarshal([]byte(request.Messages[1].Content), &account); err != nil {
			t.Errorf("retry did not use the single failed account: %v", err)
		}
		retryCalls = account.Features.Calls
		evidence := []string{}
		for _, finding := range account.Findings {
			evidence = append(evidence, finding.ID)
		}
		riskAIExecutionEnvelope(w, map[string]any{
			"risk_level": "high", "confidence": .9, "evidence_ids": evidence,
			"reason": "review failed member only", "recommendation": "ban",
			"multi_account": riskAIExecutionFixtureMultiAccount(account),
		})
	}))
	defer provider.Close()
	config.AI.Enabled, config.AI.BaseURL, config.AI.APIKey, config.AI.Model = true, provider.URL, "fixture-key", "fixture-model"
	if err := service.risk.put(t.Context(), "config", config); err != nil {
		t.Fatal(err)
	}
	var job riskScanJob
	if err := json.Unmarshal(riskScanTestHTTP(t, service, http.MethodPost, "/api/risk/scan",
		map[string]any{"user_ids": ids, "dry_run": false}, http.StatusAccepted), &job); err != nil {
		t.Fatal(err)
	}
	if err := service.runRiskJob(t.Context(), job.ID); err != nil {
		t.Fatal(err)
	}
	firstJob := riskScanReadJob(t, service, job.ID)
	var firstProgress riskScanUserProgress
	if _, err := service.risk.get(t.Context(), riskScanUserKey(job.ID, 101), &firstProgress); err != nil {
		t.Fatal(err)
	}
	stateMu.Lock()
	before, firstWrites, secondWrites := states[101], writes[101], writes[102]
	stateMu.Unlock()
	if firstJob.State != "failed" || firstJob.AIFailed != 1 || firstJob.Banned != 0 ||
		!firstProgress.ActionDone || firstProgress.Banned || before.Status != 1 || before.AuthVersion != 1 ||
		firstWrites != 0 || secondWrites != 0 {
		t.Fatalf("partial group did not preserve valid member: job=%+v user=%+v state=%+v writes=%d/%d",
			firstJob, firstProgress, before, firstWrites, secondWrites)
	}
	riskScanTestHTTP(t, service, http.MethodPost, "/api/risk/jobs/"+job.ID+"/retry", nil, http.StatusAccepted)
	if err := service.runRiskJob(t.Context(), job.ID); err != nil {
		t.Fatal(err)
	}
	finished := riskScanReadJob(t, service, job.ID)
	var afterProgress riskScanUserProgress
	_, _ = service.risk.get(t.Context(), riskScanUserKey(job.ID, 101), &afterProgress)
	stateMu.Lock()
	after, firstWrites, secondWrites := states[101], writes[101], writes[102]
	stateMu.Unlock()
	if requests.Load() != 2 || retryCalls != 8 || finished.State != "complete" || finished.Banned != 0 ||
		firstWrites != 0 || secondWrites != 0 || after != before || !afterProgress.ActionDone || afterProgress.Banned {
		t.Fatalf("group retry repeated a successful account/action: requests=%d retry calls=%d job=%+v progress=%+v before=%+v after=%+v writes=%d/%d",
			requests.Load(), retryCalls, finished, afterProgress, before, after, firstWrites, secondWrites)
	}
}

func TestRiskScanMixedKnownUnknownProviderUsageStaysPubliclyUnknown(t *testing.T) {
	service := riskTestService()
	config, ids, _ := seedRiskScanAccounts(t, service, 2)
	var requests atomic.Int32
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		number := requests.Add(1)
		body, _ := io.ReadAll(r.Body)
		output := httptest.NewRecorder()
		riskAIExecutionReplyForBody(output, body)
		var envelope map[string]any
		_ = json.Unmarshal(output.Body.Bytes(), &envelope)
		if number == 1 {
			envelope["usage"] = map[string]any{"prompt_tokens": 10, "completion_tokens": 5}
		}
		_ = json.NewEncoder(w).Encode(envelope)
	}))
	defer provider.Close()
	config.AI.Enabled, config.AI.BaseURL, config.AI.APIKey, config.AI.Model = true, provider.URL, "fixture-key", "fixture-model"
	if err := service.risk.put(t.Context(), "config", config); err != nil {
		t.Fatal(err)
	}
	job, err := service.createRiskScan(t.Context(), config, ids)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.runRiskJob(t.Context(), job.ID); err != nil {
		t.Fatal(err)
	}
	var history struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(riskScanTestHTTP(t, service, http.MethodGet, "/api/risk/jobs", nil, http.StatusOK), &history); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 2 || len(history.Items) != 1 || history.Items[0]["input_tokens"] != nil || history.Items[0]["output_tokens"] != nil {
		t.Fatalf("partial known usage was presented as total: requests=%d history=%+v", requests.Load(), history)
	}
}

func TestRiskScanUnknownReviewAllowsFailedOnlyPublicRetry(t *testing.T) {
	service := riskTestService()
	config, ids, _ := seedRiskScanAccounts(t, service, 1)
	var requests atomic.Int32
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			riskAIExecutionEnvelope(w, map[string]any{
				"risk_level": "unknown", "confidence": 0, "evidence_ids": []string{},
				"reason": "insufficient evidence", "recommendation": "review",
			})
			return
		}
		body, _ := io.ReadAll(r.Body)
		riskAIExecutionReplyForBody(w, body)
	}))
	defer provider.Close()
	config.AI.Enabled, config.AI.BaseURL, config.AI.APIKey, config.AI.Model = true, provider.URL, "fixture-key", "fixture-model"
	if err := service.risk.put(t.Context(), "config", config); err != nil {
		t.Fatal(err)
	}
	var job riskScanJob
	if err := json.Unmarshal(riskScanTestHTTP(t, service, http.MethodPost, "/api/risk/scan",
		map[string]any{"user_ids": ids}, http.StatusAccepted), &job); err != nil {
		t.Fatal(err)
	}
	if err := service.runRiskJob(t.Context(), job.ID); err != nil {
		t.Fatal(err)
	}
	first := riskScanReadJob(t, service, job.ID)
	if first.State != "failed" || first.AIFailed != 1 || first.AICompleted != 0 {
		t.Fatalf("unknown review was marked successful: %+v", first)
	}
	riskScanTestHTTP(t, service, http.MethodPost, "/api/risk/jobs/"+job.ID+"/retry", nil, http.StatusAccepted)
	if err := service.runRiskJob(t.Context(), job.ID); err != nil {
		t.Fatal(err)
	}
	last := riskScanReadJob(t, service, job.ID)
	if last.State != "complete" || last.AIFailed != 0 || last.AICompleted != 1 || requests.Load() != 2 {
		t.Fatalf("unknown review was not individually retryable: requests=%d job=%+v", requests.Load(), last)
	}
}
