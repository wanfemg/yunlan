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

type riskAIMultiAccountFixtureInput struct {
	Items []struct {
		ItemRef  string `json:"item_ref"`
		Accounts []struct {
			AccountRef                  string `json:"account_ref"`
			HistoryComplete             bool   `json:"history_complete"`
			MultiAccountWindowSeconds   int64  `json:"multi_account_window_seconds"`
			MultiAccountHistoryComplete bool   `json:"multi_account_history_complete"`
			MultiAccountEvidence        []struct {
				EvidenceID  string   `json:"evidence_id"`
				Type        string   `json:"type"`
				AccountRefs []string `json:"account_refs"`
			} `json:"multi_account_evidence"`
		} `json:"accounts"`
	} `json:"items"`
}

func riskAIMultiAccountFixture(t *testing.T, id string, kind string) riskAIReviewItem {
	t.Helper()
	item := riskAIExecutionItem(id, 101)
	item.Assessments = append(item.Assessments, riskAIExecutionItem(id+"-peer", 102).Assessments[0])
	for index := range item.Assessments {
		assessment := &item.Assessments[index]
		assessment.Findings = nil
		assessment.RelatedEvidence = nil
		related := []riskRelatedEvidence{{
			Type: kind, Source: networkSourceCall, Strength: "high", Key: "private-relation-key",
			UserIDs: []int64{101, 102}, TotalUsers: 2, FirstSeen: 100, LastSeen: 200,
		}}
		if kind == "shared_login_ip" || kind == "shared_call_ip" {
			related[0].Strength = "low"
		}
		if kind == "shared_login_ip" || kind == "shared_verified_browser_id" {
			related[0].Source = networkSourceLogin
		}
		assessment.MultiAccountEvidence = related
		assessment.MultiAccountWindowStart, assessment.MultiAccountWindowEnd = 100, 604900
		assessment.MultiAccountWindowSeconds = 7 * 86400
	}
	return item
}

func riskAIMultiAccountReadInput(t *testing.T, r *http.Request) riskAIMultiAccountFixtureInput {
	t.Helper()
	body, err := io.ReadAll(r.Body)
	if err != nil {
		t.Error(err)
		return riskAIMultiAccountFixtureInput{}
	}
	if strings.Contains(string(body), "private-relation-key") {
		t.Error("raw relationship key reached provider")
	}
	var request struct {
		Messages []struct {
			Content string `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(body, &request); err != nil || len(request.Messages) != 2 {
		t.Errorf("invalid AI request: %v", err)
		return riskAIMultiAccountFixtureInput{}
	}
	var input riskAIMultiAccountFixtureInput
	if err := json.Unmarshal([]byte(request.Messages[1].Content), &input); err != nil {
		t.Errorf("invalid structured evidence: %v", err)
	}
	return input
}

func TestRiskAIMultiAccountExecutionUsesBoundRelationshipEvidence(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		input := riskAIMultiAccountReadInput(t, r)
		if len(input.Items) != 1 || len(input.Items[0].Accounts) != 2 {
			t.Errorf("group was not sent as an independent item: %+v", input)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		output := make([]any, 0, 2)
		for _, account := range input.Items[0].Accounts {
			if len(account.MultiAccountEvidence) != 1 || len(account.MultiAccountEvidence[0].AccountRefs) != 2 {
				t.Errorf("multi-account relation or opaque peers missing: %+v", account)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if !account.HistoryComplete || account.MultiAccountHistoryComplete || account.MultiAccountWindowSeconds != 7*86400 {
				t.Errorf("short rule history was confused with the requested multi-account history: %+v", account)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			output = append(output, map[string]any{
				"account_ref": account.AccountRef, "risk_level": "medium", "confidence": .8,
				"evidence_ids": []string{}, "reason": "review", "recommendation": "review",
				"multi_account": map[string]any{
					"verdict": "suspected", "confidence": .85,
					"evidence_ids": []string{account.MultiAccountEvidence[0].EvidenceID},
					"reason":       "Shared authenticated token ownership needs review.",
				},
			})
		}
		riskAIExecutionEnvelope(w, map[string]any{"items": []any{map[string]any{
			"item_ref": input.Items[0].ItemRef, "results": output,
		}}})
	}))
	defer server.Close()
	service := riskTestService()
	item := riskAIMultiAccountFixture(t, "multi-account", "shared_token")
	item.Assessments[0].MultiAccountWindowEnd = item.Assessments[0].MultiAccountWindowStart + 86400
	config := riskAIExecutionConfig(server.URL)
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
			multi := result.MultiAccount
			if result.Status != "assessed" || multi == nil || multi.Verdict != "suspected" {
				t.Fatalf("bound per-account suspicion was lost: attempt=%d user=%d progress=%+v", attempt, id, terminal)
			}
			ids := multi.EvidenceIDs
			expected := "relation:shared_token:" + riskAIHash([]byte("private-relation-key"))[:16]
			if len(ids) != 1 || ids[0] != expected {
				t.Fatalf("opaque provider evidence was not bound to stable account evidence: %+v", multi)
			}
		}
	}
	if requests.Load() != 1 {
		t.Fatalf("stable multi-account verdict was not reused: requests=%d", requests.Load())
	}
}

func TestRiskAIMultiAccountExecutionIsolatesUnsupportedOrForeignVerdicts(t *testing.T) {
	for _, test := range []struct {
		name           string
		kind           string
		verdict        string
		change         func([]string, string) []string
		omitMulti      bool
		omitConfidence bool
		badConfidence  bool
		valid          bool
	}{
		{name: "ip-insufficient", kind: "shared_login_ip", verdict: "insufficient", valid: true},
		{name: "ip-suspected", kind: "shared_login_ip", verdict: "suspected"},
		{name: "verified-browser-suspected", kind: "shared_verified_browser_id", verdict: "suspected", valid: true},
		{name: "not-suspected", kind: "shared_token", verdict: "not_suspected", valid: true},
		{name: "foreign-evidence", kind: "shared_token", verdict: "suspected", change: func(_ []string, peer string) []string { return []string{peer} }},
		{name: "forged-evidence", kind: "shared_token", verdict: "suspected", change: func(_ []string, _ string) []string { return []string{"invented_relation"} }},
		{name: "duplicate-evidence", kind: "shared_token", verdict: "suspected", change: func(ids []string, _ string) []string { return append(ids, ids[0]) }},
		{name: "missing-evidence", kind: "shared_token", verdict: "suspected", change: func(_ []string, _ string) []string { return nil }},
		{name: "missing-multi-account", kind: "shared_token", omitMulti: true},
		{name: "missing-confidence", kind: "shared_token", verdict: "suspected", omitConfidence: true},
		{name: "invalid-confidence", kind: "shared_token", verdict: "suspected", badConfidence: true},
		{name: "unknown-verdict", kind: "shared_token", verdict: "confirmed"},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				input := riskAIMultiAccountReadInput(t, r)
				if len(input.Items) != 1 || len(input.Items[0].Accounts) != 2 ||
					len(input.Items[0].Accounts[0].MultiAccountEvidence) != 1 ||
					len(input.Items[0].Accounts[1].MultiAccountEvidence) != 1 {
					t.Error("multi-account request evidence is missing")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				accounts := input.Items[0].Accounts
				output := make([]any, 0, 2)
				for index, account := range accounts {
					evidence := []string{account.MultiAccountEvidence[0].EvidenceID}
					verdict := "insufficient"
					if index == 0 {
						verdict = test.verdict
						if test.change != nil {
							evidence = test.change(evidence, accounts[1].MultiAccountEvidence[0].EvidenceID)
						}
					}
					result := map[string]any{
						"account_ref": account.AccountRef, "risk_level": "low", "confidence": .6,
						"evidence_ids": []string{}, "reason": "review", "recommendation": "observe",
					}
					multi := map[string]any{
						"verdict": verdict, "confidence": .6, "evidence_ids": evidence, "reason": "Review relation context.",
					}
					if index == 0 && test.omitConfidence {
						delete(multi, "confidence")
					}
					if index == 0 && test.badConfidence {
						multi["confidence"] = 1.1
					}
					if index != 0 || !test.omitMulti {
						result["multi_account"] = multi
					}
					output = append(output, result)
				}
				riskAIExecutionEnvelope(w, map[string]any{"items": []any{map[string]any{
					"item_ref": input.Items[0].ItemRef, "results": output,
				}}})
			}))
			defer server.Close()
			var terminal riskAIReviewProgress
			item := riskAIMultiAccountFixture(t, test.name, test.kind)
			for index := range item.Assessments {
				item.Assessments[index].MultiAccountHistoryComplete = true
			}
			err := riskTestService().executeRiskAIReviews(context.Background(), riskAIExecutionConfig(server.URL),
				[]riskAIReviewItem{item}, func(progress riskAIReviewProgress) error {
					terminal = progress
					return nil
				})
			if err != nil {
				t.Fatal(err)
			}
			if (terminal.Results[101].Status == "assessed") != test.valid {
				t.Fatalf("unsupported or unowned conclusion escaped validation: valid=%v terminal=%+v", test.valid, terminal)
			}
			second := terminal.Results[102]
			multi := second.MultiAccount
			if second.Status != "assessed" || multi == nil || multi.Verdict != "insufficient" {
				t.Fatalf("one invalid member damaged another account's conclusion: %+v", terminal)
			}
		})
	}
}

func TestRiskAIMultiAccountExecutionDoesNotInventLegacyVerdict(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		riskAIExecutionReplyForBody(w, body)
	}))
	defer server.Close()
	item := riskAIExecutionItem("legacy-multi-omission", 101)
	var terminal riskAIReviewProgress
	if err := riskTestService().executeRiskAIReviews(context.Background(), riskAIExecutionConfig(server.URL),
		[]riskAIReviewItem{item}, func(progress riskAIReviewProgress) error {
			terminal = progress
			return nil
		}); err != nil {
		t.Fatal(err)
	}
	if terminal.Results[101].Status != "assessed" || terminal.Results[101].MultiAccount != nil {
		t.Fatalf("legacy general risk became a fabricated multi-account conclusion: %+v", terminal)
	}
}

func TestRiskAIMultiAccountFlatExecutionRequiresRelationVerdict(t *testing.T) {
	for _, omit := range []bool{false, true} {
		name := "complete"
		if omit {
			name = "omitted"
		}
		t.Run(name, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				var request struct {
					Messages []struct {
						Content string `json:"content"`
					} `json:"messages"`
				}
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil || len(request.Messages) != 2 {
					t.Errorf("invalid flat request: %v", err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				var account riskAIAccountInput
				if err := json.Unmarshal([]byte(request.Messages[1].Content), &account); err != nil ||
					len(account.MultiAccountEvidence) != 1 || account.MultiAccountEvidence[0].EvidenceID == "" ||
					len(account.MultiAccountEvidence[0].AccountRefs) != 1 {
					t.Errorf("flat relation evidence lost account binding: %+v %v", account, err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				result := map[string]any{
					"risk_level": "low", "confidence": .7, "evidence_ids": []string{},
					"reason": "review", "recommendation": "review",
				}
				if !omit {
					result["multi_account"] = map[string]any{
						"verdict": "insufficient", "confidence": .7,
						"evidence_ids": []string{account.MultiAccountEvidence[0].EvidenceID}, "reason": "Peer account context was not supplied.",
					}
				}
				riskAIExecutionEnvelope(w, result)
			}))
			defer server.Close()
			service := riskTestService()
			item := riskAIMultiAccountFixture(t, "flat-"+name, "shared_token")
			item.Assessments = item.Assessments[:1]
			for attempt := 0; attempt < 2; attempt++ {
				var terminal riskAIReviewProgress
				err := service.executeRiskAIReviews(context.Background(), riskAIExecutionConfig(server.URL),
					[]riskAIReviewItem{item}, func(progress riskAIReviewProgress) error {
						terminal = progress
						return nil
					})
				if err != nil {
					t.Fatal(err)
				}
				result := terminal.Results[101]
				if omit {
					if result.Status != "invalid" || terminal.State != "failed" {
						t.Fatalf("missing requested verdict was treated as complete: %+v", terminal)
					}
				} else if result.Status != "assessed" || result.MultiAccount == nil || result.MultiAccount.Verdict != "insufficient" {
					t.Fatalf("flat per-account conclusion was lost: %+v", terminal)
				}
			}
			expectedRequests := int32(1)
			if omit {
				expectedRequests = 2
			}
			if requests.Load() != expectedRequests {
				t.Fatalf("invalid conclusion cached or complete verdict ignored: requests=%d", requests.Load())
			}
		})
	}
}

func TestRiskAIMultiAccountCacheTracksRelationsAndRejectsLegacyOrUnboundResults(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		body, _ := io.ReadAll(r.Body)
		riskAIExecutionReplyForBody(w, body)
	}))
	defer server.Close()
	config := riskAIExecutionConfig(server.URL)
	service := riskTestService()
	item := riskAIMultiAccountFixture(t, "cache-evidence", "shared_token")
	for attempt := 0; attempt < 4; attempt++ {
		if attempt == 2 {
			item.Assessments[0].MultiAccountEvidence[0].Events++
		} else if attempt == 3 {
			item.Assessments[0].MultiAccountFingerprint = "peer-only-activity-changed"
		}
		if err := service.executeRiskAIReviews(context.Background(), config, []riskAIReviewItem{item}, nil); err != nil {
			t.Fatal(err)
		}
	}
	if requests.Load() != 3 {
		t.Fatalf("relationship event changes reused an old verdict: requests=%d", requests.Load())
	}
	for _, test := range []struct {
		name    string
		version string
		multi   *riskAIMultiAccountResult
	}{
		{name: "old-schema", version: "account-review-v2"},
		{name: "missing-required-verdict", version: riskAISchemaVersion},
		{name: "unowned-evidence", version: riskAISchemaVersion, multi: &riskAIMultiAccountResult{
			Verdict: "suspected", Confidence: .9, EvidenceIDs: []string{"relation:shared_token:foreign"}, Reason: "unowned",
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			service := riskTestService()
			prepared, err := service.prepareRiskAIItem(config, item)
			if err != nil {
				t.Fatal(err)
			}
			record := riskAICacheRecord{Version: test.version, Expires: service.now().Unix() + 3600}
			for range item.Assessments {
				record.Results = append(record.Results, riskAIResult{
					Status: "assessed", RiskLevel: "medium", Confidence: .9, Recommendation: "review", MultiAccount: test.multi,
				})
			}
			if err := service.riskModule().put(context.Background(), prepared.key, record); err != nil {
				t.Fatal(err)
			}
			before := requests.Load()
			var terminal riskAIReviewProgress
			err = service.executeRiskAIReviews(context.Background(), config, []riskAIReviewItem{item}, func(progress riskAIReviewProgress) error {
				terminal = progress
				return nil
			})
			if err != nil || requests.Load()-before != 1 || terminal.State != "completed" {
				t.Fatalf("legacy or unbound cached result escaped reevaluation: requests=%d err=%v result=%+v",
					requests.Load()-before, err, terminal)
			}
		})
	}
}
