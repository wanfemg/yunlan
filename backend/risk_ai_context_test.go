package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

type riskAIPeerContextFixtureAccount struct {
	AccountRef string `json:"account_ref"`
	Evidence   []struct {
		TotalUsers    int      `json:"total_users"`
		ProvidedUsers int      `json:"provided_users"`
		Truncated     bool     `json:"truncated"`
		AccountRefs   []string `json:"account_refs"`
	} `json:"multi_account_evidence"`
}

func TestRiskAIMultiAccountWireMarksMissingPeerContext(t *testing.T) {
	for _, test := range []struct {
		name              string
		groups            [][]int64
		truncatedContexts int32
	}{
		{name: "overlapping-groups", groups: [][]int64{{1, 2}, {2, 3}}, truncatedContexts: 2},
		{name: "six-member-chunks", groups: [][]int64{{1, 2, 3, 4, 5, 6}}, truncatedContexts: 6},
	} {
		t.Run(test.name, func(t *testing.T) {
			users := map[int64]*riskScanUserProgress{}
			assessments := map[int64]*riskAssessment{}
			job := &riskScanJob{Mode: "incremental"}
			for groupIndex, group := range test.groups {
				for _, id := range group {
					if assessments[id] == nil {
						assessment := &riskAssessment{
							ID: fmt.Sprintf("assessment-%d", id), UserID: id, RuleVersion: 1,
							EvidenceFingerprint: fmt.Sprintf("fingerprint-%d", id), HistoryComplete: true,
							MultiAccountHistoryComplete: true, MultiAccountWindowSeconds: 7 * 86400,
							MultiAccountWindowStart: 100, MultiAccountWindowEnd: 604900,
						}
						assessments[id] = assessment
						users[id] = &riskScanUserProgress{UserID: id, AssessmentID: assessment.ID, RulesDone: true, AISelected: true}
						job.UserIDs = append(job.UserIDs, id)
					}
					assessments[id].MultiAccountEvidence = append(assessments[id].MultiAccountEvidence, riskRelatedEvidence{
						Type: "shared_token", Source: networkSourceCall, Strength: "high",
						Key: fmt.Sprintf("group-%d", groupIndex), UserIDs: append([]int64(nil), group...),
						TotalUsers: len(group), Events: len(group), FirstSeen: 100, LastSeen: 200,
					})
				}
			}
			work := buildRiskScanItems(job, users, assessments, &riskPreparedScanEvidence{Groups: test.groups}, nil)
			items := make([]riskAIReviewItem, 0, len(work))
			assigned := map[int64]bool{}
			for _, itemID := range job.ItemIDs {
				item := work[itemID]
				review := riskAIReviewItem{ID: item.ID, Fingerprint: item.Fingerprint}
				for _, id := range item.UserIDs {
					if assigned[id] {
						t.Fatalf("account %d was assigned to multiple review items", id)
					}
					assigned[id] = true
					review.Assessments = append(review.Assessments, *assessments[id])
				}
				items = append(items, review)
			}
			if len(items) != 2 || len(assigned) != len(job.UserIDs) {
				t.Fatalf("fixture did not exercise overlapping/chunked singletons: %+v", items)
			}
			var requests, truncated atomic.Int32
			provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				body, _ := io.ReadAll(r.Body)
				var request struct {
					Messages []struct {
						Content string `json:"content"`
					} `json:"messages"`
				}
				if err := json.Unmarshal(body, &request); err != nil || len(request.Messages) != 2 {
					t.Errorf("invalid review request: %v", err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				var input struct {
					Items []struct {
						Accounts []riskAIPeerContextFixtureAccount `json:"accounts"`
					} `json:"items"`
				}
				if err := json.Unmarshal([]byte(request.Messages[1].Content), &input); err != nil {
					t.Error(err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				accounts := []riskAIPeerContextFixtureAccount{}
				for _, item := range input.Items {
					accounts = append(accounts, item.Accounts...)
				}
				if len(input.Items) == 0 {
					var account riskAIPeerContextFixtureAccount
					if err := json.Unmarshal([]byte(request.Messages[1].Content), &account); err != nil {
						t.Error(err)
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					accounts = append(accounts, account)
				}
				for _, account := range accounts {
					for _, evidence := range account.Evidence {
						missingPeers := len(evidence.AccountRefs) < evidence.TotalUsers
						if evidence.ProvidedUsers != len(evidence.AccountRefs) || evidence.Truncated != missingPeers {
							t.Errorf("provider received false full-group context: %+v", evidence)
							w.WriteHeader(http.StatusBadRequest)
							return
						}
						if missingPeers {
							truncated.Add(1)
						}
					}
				}
				if !strings.Contains(request.Messages[0].Content, "Missing peer accounts") {
					t.Error("provider was not instructed to preserve uncertainty when peer context is missing")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				riskAIExecutionReplyForBody(w, body)
			}))
			defer provider.Close()
			reviewed := map[int64]int{}
			err := riskTestService().executeRiskAIReviews(context.Background(), riskAIExecutionConfig(provider.URL), items,
				func(progress riskAIReviewProgress) error {
					for id, result := range progress.Results {
						if result.Status != "assessed" || result.MultiAccount == nil || result.MultiAccount.Verdict != "insufficient" {
							t.Errorf("context-limited account did not receive an independent insufficient result: %+v", progress)
						}
						reviewed[id]++
					}
					return nil
				})
			if err != nil || requests.Load() != 2 || truncated.Load() != test.truncatedContexts {
				t.Fatalf("missing-peer context was dropped: err=%v requests=%d truncated=%d",
					err, requests.Load(), truncated.Load())
			}
			for _, id := range job.UserIDs {
				if reviewed[id] != 1 {
					t.Fatalf("account %d received %d review results", id, reviewed[id])
				}
				for _, evidence := range assessments[id].MultiAccountEvidence {
					if evidence.Truncated {
						t.Fatalf("wire truncation mutated original evidence: %+v", evidence)
					}
				}
			}
		})
	}
}

func TestRiskAIMultiAccountPartialContextPreservesUncertaintyAndStrongClues(t *testing.T) {
	for _, test := range []struct {
		name              string
		verdict           string
		missingPeer       bool
		evidenceTruncated bool
		relationTruncated bool
		valid             bool
	}{
		{name: "complete-not-suspected", verdict: "not_suspected", valid: true},
		{name: "missing-peer-not-suspected", verdict: "not_suspected", missingPeer: true},
		{name: "missing-peer-insufficient", verdict: "insufficient", missingPeer: true, valid: true},
		{name: "missing-peer-strong-suspected", verdict: "suspected", missingPeer: true, valid: true},
		{name: "bounded-evidence-not-suspected", verdict: "not_suspected", evidenceTruncated: true},
		{name: "bounded-evidence-strong-suspected", verdict: "suspected", evidenceTruncated: true, valid: true},
		{name: "bounded-relation-not-suspected", verdict: "not_suspected", relationTruncated: true},
		{name: "bounded-relation-strong-suspected", verdict: "suspected", relationTruncated: true, valid: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var requests atomic.Int32
			provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				var request struct {
					Messages []struct {
						Content string `json:"content"`
					} `json:"messages"`
				}
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil || len(request.Messages) != 2 {
					t.Errorf("invalid provider request: %v", err)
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
				resultFor := func(account riskAIAccountInput) map[string]any {
					return map[string]any{
						"risk_level": "low", "confidence": .7, "evidence_ids": []string{},
						"reason": "review", "recommendation": "review",
						"multi_account": map[string]any{
							"verdict": test.verdict, "confidence": .7,
							"evidence_ids": []string{account.MultiAccountEvidence[0].EvidenceID},
							"reason":       "Review the supplied direct relation.",
						},
					}
				}
				if len(input.Items) == 0 {
					var account riskAIAccountInput
					if err := json.Unmarshal([]byte(request.Messages[1].Content), &account); err != nil {
						t.Error(err)
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					riskAIExecutionEnvelope(w, resultFor(account))
					return
				}
				output := []any{}
				for _, item := range input.Items {
					results := []any{}
					for _, account := range item.Accounts {
						result := resultFor(account)
						result["account_ref"] = account.AccountRef
						results = append(results, result)
					}
					output = append(output, map[string]any{"item_ref": item.ItemRef, "results": results})
				}
				riskAIExecutionEnvelope(w, map[string]any{"items": output})
			}))
			defer provider.Close()
			service := riskTestService()
			item := riskAIMultiAccountFixture(t, test.name, "shared_token")
			if test.missingPeer {
				item.Assessments = item.Assessments[:1]
			}
			for index := range item.Assessments {
				item.Assessments[index].MultiAccountHistoryComplete = true
				item.Assessments[index].MultiAccountEvidenceTruncated = test.evidenceTruncated
				item.Assessments[index].MultiAccountEvidence[0].Truncated = test.relationTruncated
			}
			for attempt := 0; attempt < 2; attempt++ {
				var terminal riskAIReviewProgress
				err := service.executeRiskAIReviews(context.Background(), riskAIExecutionConfig(provider.URL),
					[]riskAIReviewItem{item}, func(progress riskAIReviewProgress) error {
						terminal = progress
						return nil
					})
				if err != nil {
					t.Fatal(err)
				}
				for _, assessment := range item.Assessments {
					result := terminal.Results[assessment.UserID]
					if (result.Status == "assessed") != test.valid {
						t.Fatalf("partial context erased a real clue or allowed an exclusion: %+v", terminal)
					}
					if test.valid && (result.MultiAccount == nil || result.MultiAccount.Verdict != test.verdict) {
						t.Fatalf("valid independent verdict was changed: %+v", result)
					}
				}
			}
			expectedRequests := int32(1)
			if !test.valid {
				expectedRequests = 2
			}
			if requests.Load() != expectedRequests {
				t.Fatalf("invalid partial-context verdict was cached: requests=%d", requests.Load())
			}
		})
	}
}

func TestRiskAIMultiAccountCacheRejectsExclusionWithMissingPeers(t *testing.T) {
	var requests atomic.Int32
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		body, _ := io.ReadAll(r.Body)
		riskAIExecutionReplyForBody(w, body)
	}))
	defer provider.Close()
	service := riskTestService()
	item := riskAIMultiAccountFixture(t, "cached-exclusion", "shared_token")
	item.Assessments = item.Assessments[:1]
	config := riskAIExecutionConfig(provider.URL)
	prepared, err := service.prepareRiskAIItem(config, item)
	if err != nil {
		t.Fatal(err)
	}
	record := riskAICacheRecord{
		Version: riskAISchemaVersion, Expires: service.now().Unix() + 3600,
		Results: []riskAIResult{{
			Status: "assessed", RiskLevel: "low", Confidence: .7, Recommendation: "observe",
			MultiAccount: &riskAIMultiAccountResult{
				Verdict: "not_suspected", Confidence: .7,
				EvidenceIDs: []string{riskAIMultiAccountEvidenceID(item.Assessments[0].MultiAccountEvidence[0])},
				Reason:      "Unsupported exclusion from partial group context.",
			},
		}},
	}
	if err := service.riskModule().put(context.Background(), prepared.key, record); err != nil {
		t.Fatal(err)
	}
	var terminal riskAIReviewProgress
	err = service.executeRiskAIReviews(context.Background(), config, []riskAIReviewItem{item}, func(progress riskAIReviewProgress) error {
		terminal = progress
		return nil
	})
	result := terminal.Results[101]
	if err != nil || requests.Load() != 1 || result.Status != "assessed" ||
		result.MultiAccount == nil || result.MultiAccount.Verdict != "insufficient" {
		t.Fatalf("cached partial-group exclusion bypassed context validation: requests=%d err=%v result=%+v",
			requests.Load(), err, terminal)
	}
}
