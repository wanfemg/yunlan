package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRiskMultiAccountDenseGroupsFitConfiguredInputBudget(t *testing.T) {
	service := riskTestService()
	config := defaultRiskConfig()
	config.AI.MaxInputBytes, config.AI.BatchSize = 12000, 5
	config.AI.RequestsPerMinute, config.AI.RetryLimit = 600, 0
	users, assessments := map[int64]*riskScanUserProgress{}, map[int64]*riskAssessment{}
	ids := []int64{101, 102, 103, 104, 105}
	for _, id := range ids {
		users[id] = &riskScanUserProgress{UserID: id, AssessmentID: fmt.Sprint(id), RulesDone: true, AISelected: true}
		assessment := &riskAssessment{
			ID: fmt.Sprint(id), UserID: id, RuleVersion: 1, Level: "low",
			Features:            riskFeatures{CallIPs: []string{}, LoginIPs: []string{}},
			EvidenceFingerprint: fmt.Sprintf("dense-%d", id), MultiAccountWindowSeconds: 604800,
		}
		for group := 0; group < 10; group++ {
			assessment.MultiAccountEvidence = append(assessment.MultiAccountEvidence, riskRelatedEvidence{
				Type: "shared_login_ip", Source: networkSourceLogin, Strength: "low",
				Key: fmt.Sprintf("relation-%d", group), UserIDs: ids, TotalUsers: 5,
				Events: 15, FirstSeen: 100, LastSeen: 200,
			})
		}
		assessments[id] = assessment
	}
	job := &riskScanJob{Mode: "incremental", UserIDs: ids, Config: config}
	work := buildRiskScanItems(job, users, assessments, &riskPreparedScanEvidence{Groups: [][]int64{ids}}, nil)
	items := []riskAIReviewItem{}
	for _, itemID := range job.ItemIDs {
		saved := work[itemID]
		item := riskAIReviewItem{ID: saved.ID, Fingerprint: saved.Fingerprint}
		for _, id := range saved.UserIDs {
			item.Assessments = append(item.Assessments, *assessments[id])
		}
		prepared, err := service.prepareRiskAIItem(config, item)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := riskAIBuildBatch(config.AI, []riskAIPreparedItem{prepared}); err != nil {
			t.Fatalf("dense matrix group was queued with %d accounts beyond the configured input budget: %v", len(item.Assessments), err)
		}
		items = append(items, item)
	}
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if len(body) > config.AI.MaxInputBytes {
			t.Errorf("provider received %d bytes beyond budget", len(body))
		}
		riskAIExecutionReplyForBody(w, body)
	}))
	defer provider.Close()
	config.AI.BaseURL, config.AI.Model, config.AI.APIKey = provider.URL, "fixture-model", "fixture-key"
	reviewed := 0
	if err := service.executeRiskAIReviews(context.Background(), config, items, func(progress riskAIReviewProgress) error {
		for _, result := range progress.Results {
			if result.Status != "assessed" {
				t.Errorf("dense relation account failed review: %+v", result)
			} else {
				reviewed++
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if reviewed != len(ids) {
		t.Fatalf("dense group lost accounts during budget-aware splitting: %d", reviewed)
	}
}
