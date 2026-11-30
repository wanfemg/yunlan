package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestRiskManualOnlyScanIgnoresLegacyAutomaticExecution(t *testing.T) {
	service := riskTestService()
	config, ids, writes := seedRiskScanAccounts(t, service, 1)
	config.AutoExecute, config.DryRun = true, false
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
	job = riskScanReadJob(t, service, job.ID)
	actions, err := service.risk.list(t.Context(), "action:", 10)
	if err != nil || job.State != "complete" || job.Banned != 0 || writes.Load() != 0 || len(actions) != 0 {
		t.Fatalf("detection changed account state: job=%+v writes=%d actions=%d err=%v", job, writes.Load(), len(actions), err)
	}
}

func TestRiskManualOnlyActionRejectsScannerButAdminNeedsNoAssessment(t *testing.T) {
	service := riskTestService()
	state, calls := riskTestUser(service, 1)
	if _, err := service.performRiskUserAction(t.Context(), 101, "ban", "legacy automatic action", "risk-scan", "scanner"); riskTestCode(err) != http.StatusForbidden || *calls != 0 {
		t.Fatalf("scanner reached account status mutation: err=%v calls=%d", err, *calls)
	}
	result, err := service.performRiskUserAction(t.Context(), 101, "ban", "后台人工封禁", "admin", "manual")
	if err != nil || state.Status != 2 || *calls != 1 || result["action"].(riskAction).State != "verified" {
		t.Fatalf("manual confirmation required an assessment or review: result=%+v err=%v calls=%d", result, err, *calls)
	}
}

func TestRiskManualOnlyLegacyFeedbackDoesNotChangeFingerprint(t *testing.T) {
	service := riskMultiAccountEvidenceService(101, 102)
	config := defaultRiskConfig()
	now := service.now().Unix()
	events := []networkEvent{
		riskLoginCorrelationTestEvent("a", 101, now-100, "8.8.8.8", riskLoginCorrelationTestUA),
		riskLoginCorrelationTestEvent("b", 102, now-50, "8.8.8.8", riskLoginCorrelationTestUA),
	}
	before, err := service.prepareRiskScanEvidence(t.Context(), config, []int64{101, 102}, now, newRiskEventSnapshot(events, nil))
	if err != nil {
		t.Fatal(err)
	}
	legacy := map[string]any{
		"id": "old-feedback", "user_id": 101, "assessment_id": "old", "status": "false_positive",
		"reason": "obsolete manual feedback", "rule_version": config.Version, "detection_revision": riskDetectionRevision,
		"rules_fingerprint": before.RulesFingerprints[101],
	}
	if err := service.risk.put(t.Context(), "review:user:101", legacy); err != nil {
		t.Fatal(err)
	}
	after, err := service.prepareRiskScanEvidence(t.Context(), config, []int64{101, 102}, now, newRiskEventSnapshot(events, nil))
	if err != nil || before.Fingerprints[101] != after.Fingerprints[101] {
		t.Fatalf("obsolete feedback still affects AI selection/cache: err=%v", err)
	}
	assessment, err := service.riskRuleAssessment(context.Background(), 101, config, "new", now, newRiskEventSnapshot(events, nil), after)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(assessment)
	var fields map[string]any
	_ = json.Unmarshal(payload, &fields)
	if _, exists := fields["review"]; exists {
		t.Fatal("obsolete manual review is still returned to clients")
	}
}

func TestRiskManualBanRemarkFailureDoesNotBlockStatusChange(t *testing.T) {
	for _, test := range []struct {
		name      string
		remark    string
		supported bool
		blocked   bool
	}{
		{name: "full-existing-remark", remark: strings.Repeat("原", 255), supported: true, blocked: true},
		{name: "upstream-without-remark", remark: "保留原备注", supported: false, blocked: true},
		{name: "append-to-supported-remark", remark: "原备注", supported: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			service := riskTestService()
			users := service.userState()
			users.initialized = true
			users.demo[101] = managedUserRecord{ID: 101, Username: "manual", Role: 1, Status: 1,
				AuthVersion: 1, AuthVersionKnown: true, Remark: test.remark, RemarkSupported: test.supported}
			gin.SetMode(gin.TestMode)
			router := gin.New()
			registerRiskControlRoutes(router, service, "manual-test")
			const note = "检测时间：2026-12-01 10:30\n判定：疑似一人多号\n封禁理由：后台人工封禁"
			body, _ := json.Marshal(map[string]any{"user_id": 101, "action": "ban", "reason": "后台人工封禁", "note": note})
			for attempt := 0; attempt < 2; attempt++ {
				request := httptest.NewRequest(http.MethodPost, "/api/risk/actions", strings.NewReader(string(body)))
				request.Header.Set("Authorization", "Bearer manual-test")
				request.Header.Set("Idempotency-Key", test.name)
				response := httptest.NewRecorder()
				router.ServeHTTP(response, request)
				var result struct {
					Success bool `json:"success"`
					Data    struct {
						Action   riskAction `json:"action"`
						Warning  string     `json:"warning"`
						Replayed bool       `json:"replayed"`
					} `json:"data"`
				}
				if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
					t.Fatal(err)
				}
				if response.Code != http.StatusOK || !result.Success ||
					result.Data.Action.State != "verified" || result.Data.Action.After.Status != 2 ||
					result.Data.Action.Note != note || result.Data.Replayed != (attempt > 0) {
					t.Fatalf("confirmed manual ban did not succeed: %d %s", response.Code, response.Body.String())
				}
				current, err := service.managedUser(t.Context(), 101)
				if err != nil || current.Status != 2 || current.AuthVersion != 2 {
					t.Fatalf("ban was not applied exactly once: user=%+v err=%v", current, err)
				}
				expected := test.remark
				if !test.blocked {
					expected += "\n" + note
				}
				if current.Remark != expected {
					t.Fatalf("ban overwrote or duplicated NewAPI remark: %q", current.Remark)
				}
				sync := result.Data.Action.RemarkSync
				if sync == nil || test.blocked && (sync.State != "blocked" || result.Data.Warning == "") ||
					!test.blocked && (sync.State != "synced" || result.Data.Warning != "") {
					t.Fatalf("remark synchronization was misreported: %+v", result.Data)
				}
			}
			actions, err := service.risk.list(t.Context(), "action:", 10)
			if err != nil || len(actions) != 1 {
				t.Fatalf("idempotent confirmation created duplicate action records: count=%d err=%v", len(actions), err)
			}
			audits, err := service.risk.list(t.Context(), "audit:", 20)
			if err != nil {
				t.Fatal(err)
			}
			verified := false
			for _, payload := range audits {
				var event struct {
					Event string `json:"event"`
					Note  string `json:"note"`
				}
				_ = json.Unmarshal(payload, &event)
				verified = verified || event.Event == "action_verified" && event.Note == note
			}
			if !verified {
				t.Fatal("verified ban lost its complete detection note in the audit")
			}
		})
	}
}
