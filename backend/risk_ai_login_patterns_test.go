package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

const riskAILoginPatternPrivateClient = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"

func riskAILoginPatternFixture(t *testing.T, name string) riskAIReviewItem {
	t.Helper()
	item := riskAIMultiAccountFixture(t, name, "shared_login_ip")
	for index := range item.Assessments {
		assessment := &item.Assessments[index]
		peerID := int64(102)
		if assessment.UserID == 102 {
			peerID = 101
		}
		payload, err := json.Marshal(map[string]any{
			"type": "shared_login_ip", "source": networkSourceLogin, "strength": "low",
			"key": "private-relation-key", "user_ids": []int64{101, 102}, "total_users": 2,
			"first_seen": 100, "last_seen": 200, "events": 4,
			"login_patterns": []any{map[string]any{
				"peer_user_id": peerID, "client_key": riskAIHash([]byte(riskAILoginPatternPrivateClient))[:32],
				"client_user_agent": riskAILoginPatternPrivateClient,
				"close_pairs":       2, "distinct_days": 1, "min_gap_seconds": 25, "max_gap_seconds": 40,
				"first_seen": 100, "last_seen": 200,
				"samples": []any{
					map[string]any{"account_at": 100, "peer_at": 125, "gap_seconds": 25},
					map[string]any{"account_at": 160, "peer_at": 200, "gap_seconds": 40},
				},
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(payload, &assessment.MultiAccountEvidence[0]); err != nil {
			t.Fatal(err)
		}
		assessment.MultiAccountHistoryComplete = true
	}
	return item
}

type riskAILoginPatternWireInput struct {
	Items []struct {
		ItemRef  string `json:"item_ref"`
		Accounts []struct {
			AccountRef string `json:"account_ref"`
			Evidence   []struct {
				EvidenceID string `json:"evidence_id"`
				Patterns   []struct {
					PeerAccountRef     string `json:"peer_account_ref"`
					PeerContextMissing bool   `json:"peer_context_missing"`
					ClientKey          string `json:"client_key"`
					ClosePairs         int    `json:"close_pairs"`
					DistinctDays       int    `json:"distinct_days"`
					MinGapSeconds      int64  `json:"min_gap_seconds"`
					MaxGapSeconds      int64  `json:"max_gap_seconds"`
				} `json:"login_patterns"`
			} `json:"multi_account_evidence"`
		} `json:"accounts"`
	} `json:"items"`
}

func TestRiskAILoginCombinationAllowsBoundNativeSuspicion(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		body, _ := io.ReadAll(r.Body)
		for _, private := range []string{riskAILoginPatternPrivateClient, "private-relation-key", `"peer_user_id"`, `"user_ids"`} {
			if strings.Contains(string(body), private) {
				t.Errorf("private login evidence reached the provider: %q", private)
			}
		}
		var request struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.Unmarshal(body, &request); err != nil || len(request.Messages) != 2 {
			t.Error("invalid provider request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var input riskAILoginPatternWireInput
		if err := json.Unmarshal([]byte(request.Messages[1].Content), &input); err != nil ||
			len(input.Items) != 1 || len(input.Items[0].Accounts) != 2 {
			t.Error("native login relation did not form a bounded account item")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		results := []any{}
		for _, account := range input.Items[0].Accounts {
			if len(account.Evidence) != 1 || len(account.Evidence[0].Patterns) != 1 {
				t.Error("AI did not receive same-client and close-login timing evidence")
			} else {
				pattern := account.Evidence[0].Patterns[0]
				if pattern.PeerAccountRef == "" || pattern.PeerAccountRef == account.AccountRef ||
					pattern.PeerContextMissing || pattern.ClientKey == "" || pattern.ClosePairs != 2 ||
					pattern.DistinctDays != 1 || pattern.MinGapSeconds != 25 || pattern.MaxGapSeconds != 40 {
					t.Errorf("login combination lost its per-account peer binding or actual timing: %+v", pattern)
				}
			}
			results = append(results, map[string]any{
				"account_ref": account.AccountRef, "risk_level": "medium", "confidence": .8,
				"evidence_ids": []string{}, "reason": "manual review", "recommendation": "review",
				"multi_account": map[string]any{
					"verdict": "suspected", "confidence": .8, "reason": "Same public exit and client with repeated close account switching.",
					"evidence_ids": []string{account.Evidence[0].EvidenceID},
				},
			})
		}
		riskAIExecutionEnvelope(w, map[string]any{"items": []any{
			map[string]any{"item_ref": input.Items[0].ItemRef, "results": results},
		}})
	}))
	defer server.Close()
	service := riskTestService()
	config := riskAIExecutionConfig(server.URL)
	item := riskAILoginPatternFixture(t, "native-login-combination")
	for attempt := 0; attempt < 2; attempt++ {
		var terminal riskAIReviewProgress
		if err := service.executeRiskAIReviews(context.Background(), config, []riskAIReviewItem{item}, func(progress riskAIReviewProgress) error {
			terminal = progress
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		for _, id := range []int64{101, 102} {
			result := terminal.Results[id]
			if result.Status != "assessed" || result.MultiAccount == nil || result.MultiAccount.Verdict != "suspected" {
				t.Fatalf("valid native IP/client/time combination was rejected: attempt=%d user=%d result=%+v", attempt, id, result)
			}
		}
	}
	if requests.Load() != 1 {
		t.Fatalf("unchanged login combination was not cached: requests=%d", requests.Load())
	}
}

func riskAILoginPatternProvider(t *testing.T, requests *atomic.Int32,
	resultFor func(riskAIAccountInput, int) map[string]any) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
				ItemRef  string               `json:"item_ref"`
				Accounts []riskAIAccountInput `json:"accounts"`
			} `json:"items"`
		}
		if err := json.Unmarshal([]byte(request.Messages[1].Content), &input); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if len(input.Items) == 0 {
			var account riskAIAccountInput
			if err := json.Unmarshal([]byte(request.Messages[1].Content), &account); err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			riskAIExecutionEnvelope(w, resultFor(account, 0))
			return
		}
		items := []any{}
		for _, item := range input.Items {
			results := []any{}
			for index, account := range item.Accounts {
				result := resultFor(account, index)
				result["account_ref"] = account.AccountRef
				results = append(results, result)
			}
			items = append(items, map[string]any{"item_ref": item.ItemRef, "results": results})
		}
		riskAIExecutionEnvelope(w, map[string]any{"items": items})
	}))
}

func riskAILoginPatternWireResult(account riskAIAccountInput, verdict string, refs []string) map[string]any {
	if refs == nil {
		refs = []string{account.MultiAccountEvidence[0].EvidenceID}
	}
	return map[string]any{
		"risk_level": "low", "confidence": .7, "evidence_ids": []string{},
		"reason": "Account-specific review", "recommendation": "review",
		"multi_account": map[string]any{
			"verdict": verdict, "confidence": .7, "evidence_ids": refs,
			"reason": "The supplied same-client switching pattern needs a manual account-specific interpretation.",
		},
	}
}

func TestRiskAILoginCombinationPreservesUncertaintyAndPeerOwnership(t *testing.T) {
	for _, test := range []struct {
		name    string
		verdict string
		change  func(*riskAIReviewItem)
		refs    func(riskAIAccountInput) []string
		valid   bool
	}{
		{name: "one-close-switch-can-be-suspected", verdict: "suspected", valid: true, change: func(item *riskAIReviewItem) {
			pattern := &item.Assessments[0].MultiAccountEvidence[0].LoginPatterns[0]
			pattern.ClosePairs, pattern.MinGapSeconds, pattern.MaxGapSeconds = 1, 25, 25
			pattern.Samples = pattern.Samples[:1]
		}},
		{name: "foreign-peer-is-not-evidence", verdict: "suspected", change: func(item *riskAIReviewItem) {
			item.Assessments[0].MultiAccountEvidence[0].LoginPatterns[0].PeerUserID = 9001
		}},
		{name: "self-is-not-peer", verdict: "suspected", change: func(item *riskAIReviewItem) {
			item.Assessments[0].MultiAccountEvidence[0].LoginPatterns[0].PeerUserID = 101
		}},
		{name: "invalid-timing-is-not-evidence", verdict: "suspected", change: func(item *riskAIReviewItem) {
			item.Assessments[0].MultiAccountEvidence[0].LoginPatterns[0].MaxGapSeconds = 86401
		}},
		{name: "client-only-is-not-combination", verdict: "suspected", change: func(item *riskAIReviewItem) {
			item.Assessments[0].MultiAccountEvidence[0].LoginPatterns[0].ClosePairs = 0
		}},
		{name: "different-client-does-not-match", verdict: "suspected", change: func(item *riskAIReviewItem) {
			item.Assessments[0].MultiAccountEvidence[0].LoginPatterns[0].ClientUserAgent = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130.0 Safari/537.36"
		}},
		{name: "call-ip-cannot-borrow-login-pattern", verdict: "suspected", change: func(item *riskAIReviewItem) {
			item.Assessments[0].MultiAccountEvidence[0].Type = "shared_call_ip"
			item.Assessments[0].MultiAccountEvidence[0].Source = networkSourceCall
		}},
		{name: "incomplete-history-cannot-exclude", verdict: "not_suspected", change: func(item *riskAIReviewItem) {
			item.Assessments[0].MultiAccountHistoryComplete = false
		}},
		{name: "missing-evidence-cannot-exclude", verdict: "not_suspected", refs: func(riskAIAccountInput) []string { return []string{} }},
		{name: "benign-interpretation-is-not-forced-positive", verdict: "not_suspected", valid: true},
		{name: "combination-cannot-be-ignored-when-excluding", verdict: "not_suspected",
			change: func(item *riskAIReviewItem) {
				other := item.Assessments[0].MultiAccountEvidence[0]
				other.Type, other.Source, other.Key, other.LoginPatterns = "shared_call_ip", networkSourceCall, "other-exit", nil
				item.Assessments[0].MultiAccountEvidence = append(item.Assessments[0].MultiAccountEvidence, other)
			},
			refs: func(account riskAIAccountInput) []string { return []string{account.MultiAccountEvidence[1].EvidenceID} },
		},
		{name: "missing-peer-keeps-observed-positive", verdict: "suspected", valid: true, change: func(item *riskAIReviewItem) {
			item.Assessments = item.Assessments[:1]
		}},
		{name: "missing-peer-cannot-exclude", verdict: "not_suspected", change: func(item *riskAIReviewItem) {
			item.Assessments = item.Assessments[:1]
		}},
		{name: "bounded-patterns-cannot-exclude", verdict: "not_suspected", change: func(item *riskAIReviewItem) {
			item.Assessments[0].MultiAccountEvidence[0].LoginPatternsTruncated = true
		}},
		{name: "insufficient-is-an-honest-result", verdict: "insufficient", valid: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var requests atomic.Int32
			provider := riskAILoginPatternProvider(t, &requests, func(account riskAIAccountInput, index int) map[string]any {
				verdict, refs := "insufficient", []string(nil)
				if index == 0 {
					verdict = test.verdict
					if test.refs != nil {
						refs = test.refs(account)
					}
				}
				return riskAILoginPatternWireResult(account, verdict, refs)
			})
			defer provider.Close()
			service := riskTestService()
			item := riskAILoginPatternFixture(t, test.name)
			if test.change != nil {
				test.change(&item)
			}
			for attempt := 0; attempt < 2; attempt++ {
				var terminal riskAIReviewProgress
				if err := service.executeRiskAIReviews(context.Background(), riskAIExecutionConfig(provider.URL),
					[]riskAIReviewItem{item}, func(progress riskAIReviewProgress) error {
						terminal = progress
						return nil
					}); err != nil {
					t.Fatal(err)
				}
				result := terminal.Results[101]
				if (result.Status == "assessed") != test.valid {
					t.Fatalf("combination changed verdict ownership/uncertainty: valid=%t result=%+v", test.valid, result)
				}
				if test.valid && (result.MultiAccount == nil || result.MultiAccount.Verdict != test.verdict) {
					t.Fatalf("AI result was fabricated instead of validated: %+v", result)
				}
				if len(item.Assessments) > 1 && terminal.Results[102].Status != "assessed" {
					t.Fatalf("one invalid account erased its valid peer result: %+v", terminal)
				}
			}
			expectedRequests := int32(1)
			if !test.valid {
				expectedRequests = 2
			}
			if requests.Load() != expectedRequests {
				t.Fatalf("invalid combination was cached or valid evidence ignored: requests=%d", requests.Load())
			}
		})
	}
}

func TestRiskAILoginCombinationChangesInvalidateOldDecisions(t *testing.T) {
	var requests atomic.Int32
	provider := riskAILoginPatternProvider(t, &requests, func(account riskAIAccountInput, _ int) map[string]any {
		return riskAILoginPatternWireResult(account, "insufficient", nil)
	})
	defer provider.Close()
	service := riskTestService()
	config := riskAIExecutionConfig(provider.URL)
	item := riskAILoginPatternFixture(t, "combination-cache")
	for attempt := 0; attempt < 3; attempt++ {
		if attempt == 2 {
			pattern := &item.Assessments[0].MultiAccountEvidence[0].LoginPatterns[0]
			pattern.MaxGapSeconds, pattern.Samples[1].GapSeconds, pattern.Samples[1].AccountAt = 35, 35, 165
		}
		if err := service.executeRiskAIReviews(context.Background(), config, []riskAIReviewItem{item}, nil); err != nil {
			t.Fatal(err)
		}
	}
	if requests.Load() != 2 {
		t.Fatalf("changed native switching evidence reused an old decision: requests=%d", requests.Load())
	}
	prepared, err := service.prepareRiskAIItem(config, item)
	if err != nil {
		t.Fatal(err)
	}
	old := riskAICacheRecord{Version: "account-review-v3", Expires: service.now().Unix() + 3600}
	for range item.Assessments {
		old.Results = append(old.Results, riskAIResult{
			Status: "assessed", RiskLevel: "low", Confidence: .7, Recommendation: "review",
			MultiAccount: &riskAIMultiAccountResult{Verdict: "not_suspected", Confidence: .7, Reason: "Old policy excluded native IP combinations."},
		})
	}
	if err := service.riskModule().put(context.Background(), prepared.key, old); err != nil {
		t.Fatal(err)
	}
	if err := service.executeRiskAIReviews(context.Background(), config, []riskAIReviewItem{item}, nil); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 3 {
		t.Fatal("old v3 exclusion skipped the new native-combination review")
	}
}
