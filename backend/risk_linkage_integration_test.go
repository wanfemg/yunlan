package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

type riskLinkageRobotMessage struct {
	Markdown riskNotificationMessage `json:"markdown"`
	Token    string                  `json:"-"`
}

type riskLinkageHarness struct {
	t       *testing.T
	service *dashboardService
	now     int64
	router  *gin.Engine
	cookie  string
	csrf    string
	robot   chan riskLinkageRobotMessage
	code    atomic.Int64
}

func newRiskLinkageHarness(t *testing.T) *riskLinkageHarness {
	t.Helper()
	h := &riskLinkageHarness{t: t, now: 1800000000, robot: make(chan riskLinkageRobotMessage, 32)}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/status":
			fmt.Fprint(w, `{"success":true,"data":{"turnstile_check":false}}`)
		case "/api/user/login/encryption-key":
			w.WriteHeader(http.StatusNotFound)
		case "/api/user/login":
			fmt.Fprint(w, `{"success":true,"data":{"id":1}}`)
		case "/api/user/self":
			fmt.Fprint(w, `{"success":true,"data":{"id":1,"username":"owner","role":100,"status":1}}`)
		default:
			t.Errorf("unexpected local NewAPI request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(upstream.Close)
	origin, _ := url.Parse(upstream.URL)
	clock := func() time.Time { return time.Unix(h.now, 0) }
	storage := &dashboardService{
		config: Config{Mode: "demo", Timezone: "UTC", Location: time.UTC, DataDir: t.TempDir(), NetworkHistoryComplete: true},
		now:    clock,
	}
	s := &dashboardService{
		config: Config{Mode: "live", Timezone: "UTC", Location: time.UTC, DataDir: t.TempDir(),
			NetworkHistoryComplete: true, NewAPIUpstream: origin},
		now: clock,
	}
	s.risk = newRiskControlStore(storage)
	s.network = newNetworkStore(storage)
	storage.risk, storage.network = s.risk, s.network
	h.service, h.router = s, newRouter(s.config, s)
	robot := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var message riskLinkageRobotMessage
		if err := json.NewDecoder(r.Body).Decode(&message); err != nil {
			t.Errorf("local robot did not receive JSON: %v", err)
		}
		stamp := r.URL.Query().Get("timestamp")
		signature := hmac.New(sha256.New, []byte("linkage-signing-secret"))
		_, _ = signature.Write([]byte(stamp + "\nlinkage-signing-secret"))
		if stamp != strconv.FormatInt(h.now*1000, 10) ||
			r.URL.Query().Get("sign") != base64.StdEncoding.EncodeToString(signature.Sum(nil)) {
			t.Error("owner-configured robot did not receive the current signed request")
		}
		message.Token = r.URL.Query().Get("access_token")
		h.robot <- message
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"errcode":%d}`, h.code.Load())
	}))
	t.Cleanup(robot.Close)
	local, _ := url.Parse(robot.URL)
	base := robot.Client().Transport
	client := &http.Client{Transport: riskDingTalkTestTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Hostname() != "oapi.dingtalk.com" {
			t.Errorf("unexpected robot destination: %s", r.URL.Hostname())
			return nil, fmt.Errorf("unexpected robot destination")
		}
		copy := r.Clone(r.Context())
		target := *r.URL
		target.Scheme, target.Host = local.Scheme, local.Host
		copy.URL = &target
		return base.RoundTrip(copy)
	})}
	s.notifications.send = func(ctx context.Context, destination riskDingTalkDestination, message riskNotificationMessage) riskDingTalkReceipt {
		return sendRiskDingTalk(ctx, destination, message, client, clock())
	}
	h.call(http.MethodGet, "/api/auth/session", nil, http.StatusOK)
	h.call(http.MethodPost, "/api/auth/login", map[string]any{"username": "owner", "password": "fixture-password"}, http.StatusOK)
	h.saveNotifications("linkage-first")
	return h
}

func (h *riskLinkageHarness) call(method, path string, body any, status int) *httptest.ResponseRecorder {
	h.t.Helper()
	var encoded []byte
	if body != nil {
		var err error
		encoded, err = json.Marshal(body)
		if err != nil {
			h.t.Fatal(err)
		}
	}
	request := httptest.NewRequest(method, path, strings.NewReader(string(encoded)))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Idempotency-Key", notificationDigest(method+"\n"+path+"\n"+string(encoded)))
	if h.cookie != "" {
		request.Header.Set("Cookie", h.cookie)
	}
	if h.csrf != "" {
		request.Header.Set("X-CSRF-Token", h.csrf)
	}
	response := httptest.NewRecorder()
	h.router.ServeHTTP(response, request)
	if response.Code != status {
		h.t.Fatalf("%s %s returned %d, want %d: %s", method, path, response.Code, status, response.Body.String())
	}
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == ownerCookieName {
			h.cookie = cookie.String()
		}
	}
	if strings.HasPrefix(path, "/api/auth/") {
		var envelope struct {
			Data struct {
				CSRF string `json:"csrf_token"`
			} `json:"data"`
		}
		if json.Unmarshal(response.Body.Bytes(), &envelope) == nil && envelope.Data.CSRF != "" {
			h.csrf = envelope.Data.CSRF
		}
	}
	return response
}

func riskLinkageDecode(t *testing.T, response *httptest.ResponseRecorder, target any) {
	t.Helper()
	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(envelope.Data, target); err != nil {
		t.Fatal(err)
	}
}

func (h *riskLinkageHarness) saveNotifications(token string) {
	h.t.Helper()
	config := defaultRiskNotificationConfig()
	config.Enabled, config.ConsoleURL = true, "https://console.example.test/admin"
	config.Webhook = "https://oapi.dingtalk.com/robot/send?access_token=" + token
	config.Secret = "linkage-signing-secret"
	h.call(http.MethodPut, "/api/risk/notifications/config", config, http.StatusOK)
}

func (h *riskLinkageHarness) dispatch() riskLinkageRobotMessage {
	h.t.Helper()
	if err := h.service.processRiskNotification(h.t.Context()); err != nil {
		h.t.Fatal(err)
	}
	select {
	case message := <-h.robot:
		return message
	default:
		h.t.Fatal("due notification did not reach the local robot")
		return riskLinkageRobotMessage{}
	}
}

func (h *riskLinkageHarness) saveDetection(config riskConfig) {
	h.t.Helper()
	h.call(http.MethodPut, "/api/risk/config", config, http.StatusOK)
}

func (h *riskLinkageHarness) seedBurst() riskConfig {
	h.t.Helper()
	config := defaultRiskConfig()
	config.WindowSeconds, config.MinRequests, config.MaxRequestsPerMinute = 60, 2, 5
	h.saveDetection(config)
	for index := 0; index < 8; index++ {
		at := h.now - 10
		if index >= 6 {
			at = h.now - 70
		}
		if err := h.service.network.Add(h.t.Context(), networkEvent{
			ID: fmt.Sprintf("linkage-call-%d", index), Source: "api_call", UserID: 101, TokenID: 7,
			OccurredAt: at, IP: fmt.Sprintf("8.8.8.%d", index%3+1), Result: "success",
		}); err != nil {
			h.t.Fatal(err)
		}
	}
	return config
}

func (h *riskLinkageHarness) assess(level string) riskAssessment {
	h.t.Helper()
	var assessment riskAssessment
	riskLinkageDecode(h.t, h.call(http.MethodPost, "/api/risk/assess", map[string]any{"user_id": 101}, http.StatusOK), &assessment)
	if assessment.Level != level {
		h.t.Fatalf("owner assessment level = %s, want %s", assessment.Level, level)
	}
	return assessment
}

func (h *riskLinkageHarness) noDispatch() {
	h.t.Helper()
	if err := h.service.processRiskNotification(h.t.Context()); err != nil {
		h.t.Fatal(err)
	}
	select {
	case message := <-h.robot:
		h.t.Fatalf("obsolete notification reached the robot: %s", message.Markdown.Title)
	default:
	}
}

func TestRiskLinkageAssessmentReviewAndFreshLowWithdrawQueuedAlerts(t *testing.T) {
	h := newRiskLinkageHarness(t)
	h.seedBurst()
	high := h.assess("high")
	var history struct {
		Items []struct {
			State string `json:"state"`
		} `json:"items"`
	}
	riskLinkageDecode(t, h.call(http.MethodGet, "/api/risk/notifications/history", nil, http.StatusOK), &history)
	if len(history.Items) != 1 || history.Items[0].State != "pending" {
		t.Fatalf("saved high assessment did not queue a risk alert: %+v", history.Items)
	}
	h.call(http.MethodPut, "/api/risk/users/101/review", map[string]any{
		"assessment_id": high.ID, "status": "false_positive", "reason": "reviewed enterprise traffic",
	}, http.StatusOK)
	var saved struct {
		Items []riskAssessment `json:"items"`
	}
	riskLinkageDecode(t, h.call(http.MethodGet, "/api/risk/assessments", nil, http.StatusOK), &saved)
	if len(saved.Items) != 1 || saved.Items[0].Review == nil || saved.Items[0].Review.Status != "false_positive" {
		t.Fatalf("owner review did not persist on its assessment: %+v", saved.Items)
	}
	h.now++
	sameEvidence := h.assess("high")
	if sameEvidence.Review == nil || sameEvidence.Review.Status != "false_positive" ||
		sameEvidence.Review.AssessmentID != high.ID {
		t.Fatalf("same-evidence assessment dropped its existing manual review: %+v", sameEvidence.Review)
	}
	h.now += 120
	h.assess("low")
	h.now += 46
	h.noDispatch()
	riskLinkageDecode(t, h.call(http.MethodGet, "/api/risk/notifications/history", nil, http.StatusOK), &history)
	if len(history.Items) != 1 || history.Items[0].State != "skipped" {
		t.Fatalf("review exclusion or latest low left old risk deliverable: %+v", history.Items)
	}
}

func TestRiskLinkageDetectionThresholdChangeWithdrawsObsoleteAlert(t *testing.T) {
	h := newRiskLinkageHarness(t)
	config := h.seedBurst()
	h.assess("high")
	h.now++
	config.MaxRequestsPerMinute = 7
	h.saveDetection(config)
	var analysis riskAssessment
	riskLinkageDecode(t, h.call(http.MethodGet, "/api/risk/users/101/analysis", nil, http.StatusOK), &analysis)
	if analysis.Level != "low" {
		t.Fatalf("current detection policy did not clear the threshold finding: %s", analysis.Level)
	}
	h.now += 46
	h.noDispatch()
}

func TestRiskLinkageCurrentHighReplacesOnlyWithdrawnUndeliveredAssessment(t *testing.T) {
	for _, scenario := range []struct {
		name      string
		withdraw  bool
		delivered bool
	}{
		{name: "new assessment before withdrawal"},
		{name: "new assessment after withdrawal", withdraw: true},
		{name: "already delivered risk remains deduplicated", delivered: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			h := newRiskLinkageHarness(t)
			config := h.seedBurst()
			h.assess("high")
			if scenario.delivered {
				h.now += 46
				h.dispatch()
			}
			h.now++
			config.MaxRequestsPerMinute = 4
			h.saveDetection(config)
			if scenario.withdraw {
				h.now += 45
				h.noDispatch()
			}
			h.assess("high")
			h.now += 46
			if scenario.delivered {
				h.noDispatch()
			} else if message := h.dispatch(); !strings.HasPrefix(message.Markdown.Title, "[高风险待复核]") {
				t.Fatalf("current valid high-risk assessment was not delivered: %s", message.Markdown.Title)
			}
		})
	}
}

func TestRiskLinkageLatestSeverityUsesCurrentNotificationThreshold(t *testing.T) {
	for _, minimum := range []string{"medium", "high"} {
		t.Run(minimum, func(t *testing.T) {
			h := newRiskLinkageHarness(t)
			notification := defaultRiskNotificationConfig()
			notification.Enabled, notification.MinimumLevel = true, minimum
			h.call(http.MethodPut, "/api/risk/notifications/config", notification, http.StatusOK)
			h.seedBurst()
			h.assess("high")
			h.now += 55
			for index := 0; index < 10; index++ {
				if err := h.service.network.Add(t.Context(), networkEvent{
					ID: fmt.Sprintf("linkage-login-%d", index), Source: "login", UserID: 101,
					OccurredAt: h.now - 1, IP: "8.8.4.4", Result: "failure",
				}); err != nil {
					t.Fatal(err)
				}
			}
			h.assess("medium")
			if minimum == "high" {
				h.noDispatch()
			} else if message := h.dispatch(); !strings.HasPrefix(message.Markdown.Title, "[风险待复核]") ||
				strings.Contains(message.Markdown.Text, "高风险") {
				t.Fatalf("robot received obsolete high severity after latest medium assessment: %+v", message.Markdown)
			}
		})
	}
}

func TestRiskLinkageLogReadFloorWithdrawsEarlierQueuedAssessment(t *testing.T) {
	h := newRiskLinkageHarness(t)
	h.service.config.ConnectionSettingsFile = filepath.Join(h.service.config.DataDir, "connections.json")
	h.service.config.connectionBase = map[string]string{"APP_MODE": "demo"}
	h.seedBurst()
	h.assess("high")
	h.call(http.MethodPut, "/api/system/connections", map[string]any{
		"values": map[string]string{}, "log_read_start": map[string]any{"mode": "now"},
	}, http.StatusOK)
	var saved struct {
		Items []riskAssessment `json:"items"`
	}
	riskLinkageDecode(t, h.call(http.MethodGet, "/api/risk/assessments", nil, http.StatusOK), &saved)
	if len(saved.Items) != 0 {
		t.Fatalf("locked log floor still exposes an earlier assessment: %+v", saved.Items)
	}
	h.now += 46
	h.noDispatch()
}

func TestRiskLinkageOwnedActionsPersistAndNotifyOnlyVerifiedTransitions(t *testing.T) {
	h := newRiskLinkageHarness(t)
	ban := map[string]any{"user_id": 101, "action": "ban", "reason": "reviewed evidence"}
	var result struct {
		Action   riskAction `json:"action"`
		Replayed bool       `json:"replayed"`
	}
	riskLinkageDecode(t, h.call(http.MethodPost, "/api/risk/actions", ban, http.StatusOK), &result)
	if result.Action.State != "verified" || !result.Action.OwnsTransition ||
		result.Action.Before.Status != 1 || result.Action.After.Status != 2 {
		t.Fatalf("ban did not persist a verified owned transition: %+v", result.Action)
	}
	banID := result.Action.ID
	riskLinkageDecode(t, h.call(http.MethodPost, "/api/risk/actions", ban, http.StatusOK), &result)
	if !result.Replayed {
		t.Fatal("same owner action was not idempotently replayed")
	}
	h.code.Store(-1)
	message := h.dispatch()
	if !strings.HasPrefix(message.Markdown.Title, "[封禁已验证]") ||
		!strings.Contains(message.Markdown.Text, "view=actions") ||
		!strings.Contains(message.Markdown.Text, "https://console.example.test/admin/risk?") {
		t.Fatalf("verified action did not generate a usable action-history message: %+v", message.Markdown)
	}
	h.noDispatch()
	var history struct {
		Items []struct {
			State    string `json:"state"`
			Attempts int    `json:"attempts"`
		} `json:"items"`
	}
	riskLinkageDecode(t, h.call(http.MethodGet, "/api/risk/notifications/history", nil, http.StatusOK), &history)
	if len(history.Items) != 1 || history.Items[0].State != "pending" || history.Items[0].Attempts != 1 {
		t.Fatalf("failed robot receipt lost the durable retry or duplicated the action: %+v", history.Items)
	}
	h.now += 30
	h.code.Store(0)
	h.dispatch()
	h.call(http.MethodPost, "/api/risk/actions/"+banID+"/release", map[string]any{"reason": "case resolved"}, http.StatusOK)
	h.now += 6
	if message := h.dispatch(); !strings.HasPrefix(message.Markdown.Title, "[解封已验证]") {
		t.Fatalf("owned release did not produce verified unban: %s", message.Markdown.Title)
	}
	var actions struct {
		Items []riskAction `json:"items"`
	}
	riskLinkageDecode(t, h.call(http.MethodGet, "/api/risk/actions", nil, http.StatusOK), &actions)
	if len(actions.Items) != 2 {
		t.Fatalf("owner action history lost the ban/release pair: %+v", actions.Items)
	}
	foundReleased, foundRelease := false, false
	for _, action := range actions.Items {
		foundReleased = foundReleased || action.ID == banID && action.State == "released" && action.ReleasedBy != ""
		foundRelease = foundRelease || action.Action == "unban" && action.State == "verified" &&
			action.OwnsTransition && action.Releases == banID && action.After.Status == 1
	}
	if !foundReleased || !foundRelease {
		t.Fatalf("verified release did not persist both ownership records: %+v", actions.Items)
	}
}

func TestRiskLinkageOwnerManualRetryAndConfigurationIsolation(t *testing.T) {
	t.Run("retry uses the same saved destination", func(t *testing.T) {
		h := newRiskLinkageHarness(t)
		h.code.Store(310000)
		h.call(http.MethodPost, "/api/risk/notifications/test", map[string]any{}, http.StatusOK)
		h.dispatch()
		var history struct {
			Items []struct {
				ID    string `json:"id"`
				State string `json:"state"`
			} `json:"items"`
		}
		riskLinkageDecode(t, h.call(http.MethodGet, "/api/risk/notifications/history", nil, http.StatusOK), &history)
		if len(history.Items) != 1 || history.Items[0].State != "failed" {
			t.Fatalf("robot rejection was not exposed as a failed record: %+v", history.Items)
		}
		h.call(http.MethodPost, "/api/risk/notifications/retry", map[string]any{"id": history.Items[0].ID}, http.StatusOK)
		h.now += 6
		h.code.Store(0)
		if message := h.dispatch(); message.Token != "linkage-first" {
			t.Fatal("manual retry used a different saved robot")
		}
		var status struct {
			DeliveryVerified bool `json:"delivery_verified"`
			Sent             int  `json:"sent"`
		}
		riskLinkageDecode(t, h.call(http.MethodGet, "/api/risk/notifications/status", nil, http.StatusOK), &status)
		if !status.DeliveryVerified || status.Sent != 1 {
			t.Fatalf("confirmed retry did not update owner delivery status: %+v", status)
		}
	})
	t.Run("new destination cannot inherit old payloads or receipts", func(t *testing.T) {
		h := newRiskLinkageHarness(t)
		h.code.Store(310000)
		h.call(http.MethodPost, "/api/risk/notifications/test", map[string]any{}, http.StatusOK)
		h.dispatch()
		var history struct {
			Items []struct {
				ID    string `json:"id"`
				State string `json:"state"`
			} `json:"items"`
		}
		riskLinkageDecode(t, h.call(http.MethodGet, "/api/risk/notifications/history", nil, http.StatusOK), &history)
		failedID := history.Items[0].ID
		h.now += 31
		h.call(http.MethodPost, "/api/risk/notifications/test", map[string]any{}, http.StatusOK)
		h.saveNotifications("linkage-second")
		h.call(http.MethodPost, "/api/risk/notifications/retry", map[string]any{"id": failedID}, http.StatusConflict)
		h.noDispatch()
		var status struct {
			DeliveryVerified bool  `json:"delivery_verified"`
			LastSuccess      int64 `json:"last_success"`
			LastErrorAt      int64 `json:"last_error_at"`
		}
		riskLinkageDecode(t, h.call(http.MethodGet, "/api/risk/notifications/status", nil, http.StatusOK), &status)
		if status.DeliveryVerified || status.LastSuccess != 0 || status.LastErrorAt != 0 {
			t.Fatalf("new destination inherited the old robot receipt: %+v", status)
		}
		h.now += 31
		h.code.Store(0)
		h.call(http.MethodPost, "/api/risk/notifications/test", map[string]any{}, http.StatusOK)
		if message := h.dispatch(); message.Token != "linkage-second" {
			t.Fatal("new owner test did not use the newly saved destination")
		}
	})
}

func TestRiskLinkageAIRecoveryWaitsForFaultReceipt(t *testing.T) {
	h := newRiskLinkageHarness(t)
	config := h.seedBurst()
	var requests atomic.Int32
	ai := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"choices":[{"message":{"content":"{\"risk_level\":\"high\",\"confidence\":0.8,\"evidence_ids\":[\"token_fanout_with_burst\"],\"reason\":\"review\",\"recommendation\":\"review\"}"}}]}`)
	}))
	t.Cleanup(ai.Close)
	config.AI = riskAIConfig{
		Enabled: true, BaseURL: ai.URL, APIKey: "local-ai-fixture", Model: "fixture-model", TimeoutSeconds: 2,
	}
	h.saveDetection(config)
	if first := h.assess("high"); first.AI.Status != "unavailable" {
		t.Fatalf("local AI failure did not persist an unavailable assessment: %+v", first.AI)
	}
	if latest := h.assess("high"); latest.AI.Status != "assessed" {
		t.Fatalf("local AI recovery did not persist a usable assessment: %+v", latest.AI)
	}
	h.code.Store(-1)
	if message := h.dispatch(); !strings.HasPrefix(message.Markdown.Title, "[检测异常]") {
		t.Fatalf("AI failure did not queue its fault before recovery: %s", message.Markdown.Title)
	}
	h.now += 6
	h.code.Store(0)
	h.noDispatch()
	h.now += 24
	if message := h.dispatch(); !strings.HasPrefix(message.Markdown.Title, "[检测异常]") {
		t.Fatalf("AI fault retry was overtaken by recovery: %s", message.Markdown.Title)
	}
	h.now += 6
	if message := h.dispatch(); !strings.HasPrefix(message.Markdown.Title, "[检测已恢复]") {
		t.Fatalf("confirmed AI fault did not release its recovery message: %s", message.Markdown.Title)
	}
}

func TestRiskLinkageUncertainActionReplayAndReadOnlyReconciliationNeverClaimSuccess(t *testing.T) {
	h := newRiskLinkageHarness(t)
	action := riskAction{
		ID: "restart-uncertain", UserID: 104, Action: "ban", Reason: "prior interrupted operation",
		Operator: "admin", State: "uncertain", CreatedAt: h.now, UpdatedAt: h.now,
		Before: riskUserState{ID: 104, Status: 1, Role: 1, AuthVersion: 1, AuthVersionKnown: true},
	}
	if err := h.service.riskModule().put(t.Context(), "action:"+action.ID, action); err != nil {
		t.Fatal(err)
	}
	h.now++
	if err := h.service.reconcileRiskNotifications(t.Context()); err != nil {
		t.Fatal(err)
	}
	message := h.dispatch()
	if !strings.HasPrefix(message.Markdown.Title, "[处置待核对]") || strings.Contains(message.Markdown.Title, "封禁已验证") {
		t.Fatalf("replayed uncertain action claimed a verified ban: %s", message.Markdown.Title)
	}
	if err := h.service.reconcileRiskNotifications(t.Context()); err != nil {
		t.Fatal(err)
	}
	h.now += 6
	h.noDispatch()
	var result struct {
		Action        riskAction `json:"action"`
		UpstreamWrite bool       `json:"upstream_write"`
	}
	riskLinkageDecode(t, h.call(http.MethodPost, "/api/risk/actions/"+action.ID+"/reconcile",
		map[string]any{"reason": "read the current upstream state"}, http.StatusOK), &result)
	if result.Action.State != "conflict" || result.Action.OwnsTransition || result.UpstreamWrite {
		t.Fatalf("reconciliation claimed an external state change or ownership: %+v", result)
	}
	h.now += 6
	if message := h.dispatch(); !strings.HasPrefix(message.Markdown.Title, "[处置待核对]") {
		t.Fatalf("unowned state conflict was announced as a verified transition: %s", message.Markdown.Title)
	}
}

func TestRiskLinkagePermanentFaultFailureWithdrawsRecovery(t *testing.T) {
	h := newRiskLinkageHarness(t)
	config, err := h.service.riskNotificationConfig(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	records := map[string]any{
		riskNotificationIndexKey: riskNotificationIndex{IDs: []string{"notification-fault", "notification-recovery"}},
	}
	for _, recovered := range []bool{false, true} {
		id, kind, state := "notification-fault", "system_fault", "failed"
		if recovered {
			id, kind, state = "notification-recovery", "system_recovered", "pending"
		}
		event := riskNotificationEvent{ID: id, Kind: kind, FaultKey: "log_sync", Recovered: recovered, OccurredAt: h.now}
		records[riskNotificationPrefix+id] = riskNotificationOutbox{
			ID: id, Kind: kind, State: state, CreatedAt: h.now, UpdatedAt: h.now, NextAttemptAt: h.now,
			Revision: config.Revision, Fingerprint: notificationFingerprint(config), Events: []riskNotificationEvent{event},
		}
	}
	if err := h.service.riskModule().putMany(t.Context(), records); err != nil {
		t.Fatal(err)
	}
	h.noDispatch()
	var history struct {
		Items []struct {
			ID    string `json:"id"`
			State string `json:"state"`
		} `json:"items"`
	}
	riskLinkageDecode(t, h.call(http.MethodGet, "/api/risk/notifications/history", nil, http.StatusOK), &history)
	if len(history.Items) != 2 || history.Items[0].ID != "notification-recovery" || history.Items[0].State != "skipped" {
		t.Fatalf("permanently rejected fault left a misleading recovery pending: %+v", history.Items)
	}
}

func TestRiskLinkagePrunedFaultReceiptCannotAuthorizeRecovery(t *testing.T) {
	h := newRiskLinkageHarness(t)
	fault := riskNotificationEvent{ID: "retained-fault", Kind: "system_fault", FaultKey: "log_sync", OccurredAt: h.now}
	if err := h.service.enqueueRiskNotification(t.Context(), fault); err != nil {
		t.Fatal(err)
	}
	h.code.Store(310000)
	h.dispatch()
	var history struct {
		Items []struct {
			ID    string `json:"id"`
			State string `json:"state"`
		} `json:"items"`
		Total int `json:"total"`
	}
	riskLinkageDecode(t, h.call(http.MethodGet, "/api/risk/notifications/history", nil, http.StatusOK), &history)
	if len(history.Items) != 1 || history.Items[0].State != "failed" {
		t.Fatalf("local robot rejection did not persist the fault failure: %+v", history.Items)
	}
	faultID := history.Items[0].ID
	config, err := h.service.riskNotificationConfig(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	index := riskNotificationIndex{IDs: []string{faultID}}
	records := map[string]any{}
	for value := 0; value <= riskNotificationHistorySize; value++ {
		id := fmt.Sprintf("notification-retained-%03d", value)
		index.IDs = append(index.IDs, id)
		records[riskNotificationPrefix+id] = riskNotificationOutbox{
			ID: id, Kind: "action", State: "sent", CreatedAt: h.now + int64(value) + 1,
			Revision: config.Revision, Fingerprint: notificationFingerprint(config),
		}
	}
	records[riskNotificationIndexKey] = index
	if err := h.service.riskModule().putMany(t.Context(), records); err != nil {
		t.Fatal(err)
	}
	h.now += riskNotificationHistorySize + 2
	recovery := riskNotificationEvent{
		ID: "retained-recovery", Kind: "system_recovered", FaultKey: "log_sync", Recovered: true, OccurredAt: h.now,
	}
	if err := h.service.enqueueRiskNotification(t.Context(), recovery); err != nil {
		t.Fatal(err)
	}
	riskLinkageDecode(t, h.call(http.MethodGet, "/api/risk/notifications/history?limit=100&offset=500", nil, http.StatusOK), &history)
	if history.Total != riskNotificationHistorySize+1 {
		t.Fatalf("retained history was not bounded before recovery delivery: %d", history.Total)
	}
	for _, record := range history.Items {
		if record.ID == faultID {
			t.Fatal("retained-history fixture did not prune the rejected fault")
		}
	}
	h.code.Store(0)
	h.noDispatch()
	riskLinkageDecode(t, h.call(http.MethodGet, "/api/risk/notifications/history", nil, http.StatusOK), &history)
	if len(history.Items) == 0 || history.Items[0].State != "skipped" {
		t.Fatalf("missing fault receipt left recovery deliverable: %+v", history.Items)
	}
}

func TestRiskLinkageRestartPreservesSameSecondIncidentOrder(t *testing.T) {
	h := newRiskLinkageHarness(t)
	config, err := h.service.riskNotificationConfig(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	fault := riskNotificationEvent{ID: "incident-fault", Kind: "system_fault", FaultKey: "log_sync", OccurredAt: h.now}
	recovery := riskNotificationEvent{ID: "incident-recovery", Kind: "system_recovered", FaultKey: "log_sync", Recovered: true, OccurredAt: h.now}
	records := map[string]any{
		riskNotificationIndexKey: riskNotificationIndex{IDs: []string{"notification-z-fault", "notification-a-recovery"}},
	}
	for index, event := range []riskNotificationEvent{fault, recovery} {
		id := []string{"notification-z-fault", "notification-a-recovery"}[index]
		message, err := renderRiskNotification(config, []riskNotificationEvent{event})
		if err != nil {
			t.Fatal(err)
		}
		records[riskNotificationPrefix+id] = riskNotificationOutbox{
			ID: id, Kind: event.Kind, State: "pending", CreatedAt: h.now, UpdatedAt: h.now, NextAttemptAt: h.now,
			Revision: config.Revision, Fingerprint: notificationFingerprint(config),
			Title: message.Title, Text: message.Text, Events: []riskNotificationEvent{event},
		}
	}
	if err := h.service.riskModule().putMany(t.Context(), records); err != nil {
		t.Fatal(err)
	}
	if message := h.dispatch(); !strings.HasPrefix(message.Markdown.Title, "[检测异常]") {
		t.Fatalf("recovery reached the robot before its fault: %s", message.Markdown.Title)
	}
	h.now += 6
	if message := h.dispatch(); !strings.HasPrefix(message.Markdown.Title, "[检测已恢复]") {
		t.Fatalf("fault/recovery order was not preserved: %s", message.Markdown.Title)
	}
	var history struct {
		Items []struct {
			ID    string `json:"id"`
			State string `json:"state"`
		} `json:"items"`
	}
	riskLinkageDecode(t, h.call(http.MethodGet, "/api/risk/notifications/history", nil, http.StatusOK), &history)
	if len(history.Items) != 2 || history.Items[0].ID != "notification-a-recovery" ||
		history.Items[0].State != "sent" || history.Items[1].State != "sent" {
		t.Fatalf("owner history does not show the latest confirmed incident state first: %+v", history.Items)
	}
}
