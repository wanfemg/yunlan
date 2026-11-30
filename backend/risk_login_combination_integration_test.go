package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRiskLoginCombinationNativeAuditFlowsToSuspectsAndMatrix(t *testing.T) {
	service := riskMultiAccountEvidenceService(101, 102, 103)
	config := defaultRiskConfig()
	config.AI.BatchSize, config.AI.RetryLimit, config.AI.RequestsPerMinute = 5, 0, 600
	config.AutoExecute, config.DryRun = true, false
	service.risk.setUser = func(context.Context, int64, bool, string) error {
		t.Error("login correlation and AI suspicion must not grant automatic punishment")
		return nil
	}
	const agent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	now := service.now().Unix()
	for day := 1; day <= 2; day++ {
		for _, id := range []int64{101, 102, 103} {
			offset := int64(0)
			if id == 102 {
				offset = 40
			} else if id == 103 {
				offset = 3600
			}
			if err := service.network.Add(t.Context(), networkEvent{
				ID: fmt.Sprintf("native-combination-%d-%d", day, id), Source: networkSourceLogin, UserID: id,
				IP: "8.8.8.8", OccurredAt: now - int64(day)*86400 + offset,
				UserAgent: agent, Result: "success",
				Metadata: map[string]string{"ip_source": "newapi_native_login_audit"},
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	var requests, patternAccounts atomic.Int32
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "8.8.8.8") || strings.Contains(string(body), agent) ||
			strings.Contains(string(body), "peer_user_id") {
			t.Error("raw IP, client description or peer user identity reached AI")
		}
		var request struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(body, &request)
		var input struct {
			Items []struct {
				ItemRef  string `json:"item_ref"`
				Accounts []struct {
					AccountRef string `json:"account_ref"`
					Evidence   []struct {
						ID       string `json:"evidence_id"`
						Patterns []struct {
							ClosePairs int                      `json:"close_pairs"`
							Days       int                      `json:"distinct_days"`
							MinGap     int64                    `json:"min_gap_seconds"`
							Samples    []riskLoginPatternSample `json:"samples"`
						} `json:"login_patterns"`
					} `json:"multi_account_evidence"`
				} `json:"accounts"`
			} `json:"items"`
		}
		if len(request.Messages) != 2 || json.Unmarshal([]byte(request.Messages[1].Content), &input) != nil || len(input.Items) != 1 {
			t.Error("native login group did not reach provider")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		results := []any{}
		for _, account := range input.Items[0].Accounts {
			verdict, reason := "insufficient", "Only a shared IP is available"
			refs := []string{}
			for _, evidence := range account.Evidence {
				refs = append(refs, evidence.ID)
				if len(evidence.Patterns) > 0 {
					patternAccounts.Add(1)
					pattern := evidence.Patterns[0]
					if pattern.ClosePairs != 2 || pattern.Days != 2 || pattern.MinGap != 40 || len(pattern.Samples) != 2 {
						t.Errorf("native timing/client/IP combination lost its real observations: %+v", pattern)
					}
					verdict, reason = "suspected", "Repeated same-client logins on the same exit are 40 seconds apart on two days"
				}
			}
			results = append(results, map[string]any{
				"account_ref": account.AccountRef, "risk_level": "low", "confidence": .8,
				"evidence_ids": []string{}, "reason": "No short-window call abuse", "recommendation": "review",
				"multi_account": map[string]any{"verdict": verdict, "confidence": .85, "evidence_ids": refs, "reason": reason},
			})
		}
		riskAIExecutionEnvelope(w, map[string]any{"items": []any{
			map[string]any{"item_ref": input.Items[0].ItemRef, "results": results},
		}})
	}))
	defer provider.Close()
	config.AI.Enabled, config.AI.BaseURL, config.AI.Model, config.AI.APIKey = true, provider.URL, "fixture-model", "fixture-key"
	if err := service.risk.put(t.Context(), "config", config); err != nil {
		t.Fatal(err)
	}
	var job riskScanJob
	if err := json.Unmarshal(riskScanTestHTTP(t, service, http.MethodPost, "/api/risk/scan",
		map[string]any{"dry_run": false}, http.StatusAccepted), &job); err != nil {
		t.Fatal(err)
	}
	if err := service.runRiskJob(t.Context(), job.ID); err != nil {
		t.Fatal(err)
	}
	job = riskScanReadJob(t, service, job.ID)
	if job.State != "complete" || job.AIMultiAccountSuspected != 2 ||
		job.AIMultiAccountInsufficient != 1 || job.Banned != 0 || requests.Load() != 1 || patternAccounts.Load() != 2 {
		t.Fatalf("native same-client/time/IP evidence did not produce isolated review results: %+v requests=%d patterns=%d",
			job, requests.Load(), patternAccounts.Load())
	}
	var candidates struct {
		Items []riskAssessment `json:"items"`
	}
	_ = json.Unmarshal(riskScanTestHTTP(t, service, http.MethodGet, "/api/risk/candidates", nil, http.StatusOK), &candidates)
	actual := []int64{}
	for _, assessment := range candidates.Items {
		actual = append(actual, assessment.UserID)
		if assessment.Score != 0 || assessment.AutoEligible || !riskAssessmentMultiAccountSuspected(assessment) {
			t.Fatalf("native suspicion changed short-window rules or lost validation: %+v", assessment)
		}
		event := assessmentRiskNotification(assessment)
		if event.Level != "medium" || !strings.Contains(strings.Join(event.FindingIDs, ","), "ai_multi_account_suspected") {
			t.Fatal("native multi-account suspicion did not join the notification workflow")
		}
	}
	sort.Slice(actual, func(i, j int) bool { return actual[i] < actual[j] })
	if !reflect.DeepEqual(actual, []int64{101, 102}) {
		t.Fatalf("native combination omitted suspects or blamed unrelated IP member: %v", actual)
	}
	var matrix riskAccountMatrixData
	_ = json.Unmarshal(riskScanTestHTTP(t, service, http.MethodGet, "/api/risk/account-matrix", nil, http.StatusOK), &matrix)
	if len(matrix.Groups) != 1 || matrix.Groups[0].AIReview == nil ||
		matrix.Groups[0].AIReview.Suspected != 2 || matrix.Groups[0].AIReview.Insufficient != 1 {
		t.Fatalf("native suspicion did not reach account matrix: %+v", matrix.Groups)
	}
	var detail riskAssessment
	_ = json.Unmarshal(riskScanTestHTTP(t, service, http.MethodGet, "/api/risk/users/101/analysis", nil, http.StatusOK), &detail)
	if len(detail.MultiAccountEvidence) != 1 || len(detail.MultiAccountEvidence[0].LoginPatterns) != 1 ||
		detail.MultiAccountEvidence[0].LoginPatterns[0].ClientUserAgent != agent {
		t.Fatal("user detail lost the real native login combination evidence")
	}
}

func TestRiskLoginCombinationPrioritySurvivesLargeOrdinaryGroups(t *testing.T) {
	service := riskTestService()
	service.risk.readUser = func(_ context.Context, id int64) (riskUserState, error) {
		return riskUserState{ID: id, Status: 1, Role: 1}, nil
	}
	config := defaultRiskConfig()
	config.AI.RetryLimit, config.AI.RequestsPerMinute = 0, 600
	now := service.now().Unix()
	const agent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	for group := int64(0); group < 10; group++ {
		for _, id := range []int64{101, 200 + group, 300 + group} {
			event := matrixTestEvent(fmt.Sprintf("ordinary-%d-%d", group, id), networkSourceLogin,
				id, now-86400, fmt.Sprintf("8.8.4.%d", group+1), 0)
			if err := service.network.Add(t.Context(), event); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, id := range []int64{101, 102} {
		if err := service.network.Add(t.Context(), networkEvent{
			ID: fmt.Sprintf("small-native-combo-%d", id), UserID: id, Source: networkSourceLogin,
			OccurredAt: now - 86400 + (id-101)*30, Result: "success", IP: "8.8.8.8", UserAgent: agent,
			Metadata: map[string]string{"ip_source": "newapi_native_login_audit"},
		}); err != nil {
			t.Fatal(err)
		}
	}
	var sawPattern atomic.Bool
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var request struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.Unmarshal(body, &request); err != nil || len(request.Messages) != 2 {
			t.Error("invalid provider request envelope")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		sawPattern.Store(strings.Contains(request.Messages[1].Content, `"login_patterns"`))
		if !sawPattern.Load() {
			t.Error("ten larger IP groups hid the account's actual native login combination from AI")
		}
		riskAIExecutionReplyForBody(w, body)
	}))
	defer provider.Close()
	config.AI.Enabled, config.AI.BaseURL, config.AI.Model, config.AI.APIKey = true, provider.URL, "fixture-model", "fixture-key"
	if err := service.risk.put(t.Context(), "config", config); err != nil {
		t.Fatal(err)
	}
	job, err := service.createRiskScan(t.Context(), config, []int64{101})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.runRiskJob(t.Context(), job.ID); err != nil {
		t.Fatal(err)
	}
	if !sawPattern.Load() {
		t.Fatal("native login combination was never supplied for review")
	}
}
