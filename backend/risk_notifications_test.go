package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func notificationTestService(t *testing.T, mode string) (*dashboardService, *int64) {
	t.Helper()
	now := int64(1800000000)
	storage := &dashboardService{config: Config{Mode: "demo"}, now: func() time.Time { return time.Unix(now, 0) }}
	s := &dashboardService{config: Config{Mode: mode, Timezone: "UTC"}, now: storage.now}
	s.risk = newRiskControlStore(storage)
	s.network = newNetworkStore(s)
	config := defaultRiskNotificationConfig()
	config.Enabled, config.Revision = true, 1
	config.Webhook, config.Secret = "https://oapi.dingtalk.com/robot/send?access_token=fixture-private-token", "fixture-private-signing"
	if err := s.riskModule().put(t.Context(), riskNotificationConfigKey, config); err != nil {
		t.Fatal(err)
	}
	return s, &now
}

func notificationTestEvent(user int64, at int64, level string) riskNotificationEvent {
	return riskNotificationEvent{
		ID: fmt.Sprintf("assessment:%d:%d:%s", user, at, level), Kind: "assessment",
		UserID: user, OccurredAt: at, WindowStart: at - 3600, WindowEnd: at,
		Level: level, Score: 70, FindingIDs: []string{"token_fanout_with_burst"}, State: "review",
	}
}

func notificationTestRecords(t *testing.T, s *dashboardService) []riskNotificationOutbox {
	t.Helper()
	records, err := s.riskNotificationRecords(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return records
}

func TestRiskNotificationsAggregateDeduplicateEscalateAndResolve(t *testing.T) {
	s, now := notificationTestService(t, "live")
	for _, event := range []riskNotificationEvent{
		notificationTestEvent(1, *now, "medium"), notificationTestEvent(2, *now, "medium"),
		notificationTestEvent(1, *now+1, "medium"), notificationTestEvent(1, *now+2, "high"),
	} {
		if err := s.enqueueRiskNotification(t.Context(), event); err != nil {
			t.Fatal(err)
		}
	}
	records := notificationTestRecords(t, s)
	if len(records) != 1 || len(records[0].Events) != 2 || !strings.Contains(records[0].Title, "风险用户") {
		t.Fatalf("risk digest did not merge/escalate distinct accounts: %+v", records)
	}
	if err := s.enqueueRiskNotification(t.Context(), notificationTestEvent(1, *now+3, "low")); err != nil {
		t.Fatal(err)
	}
	records = notificationTestRecords(t, s)
	if len(records[0].Events) != 1 || records[0].Events[0].UserID != 2 {
		t.Fatalf("resolved account remained in pending digest: %+v", records)
	}
	if err := s.enqueueRiskNotification(t.Context(), notificationTestEvent(2, *now+4, "low")); err != nil {
		t.Fatal(err)
	}
	records = notificationTestRecords(t, s)
	if records[0].State != "skipped" {
		t.Fatal("fully resolved digest remained sendable")
	}
	if err := s.enqueueRiskNotification(t.Context(), notificationTestEvent(1, *now+5, "high")); err != nil {
		t.Fatal(err)
	}
	if len(notificationTestRecords(t, s)) != 2 {
		t.Fatal("new risk after a resolved verdict was suppressed")
	}
}

func TestRiskNotificationsSuppressedWatermarkRejectsOlderResolution(t *testing.T) {
	s, now := notificationTestService(t, "live")
	for _, event := range []riskNotificationEvent{
		notificationTestEvent(1, *now, "high"),
		notificationTestEvent(1, *now+100, "high"),
		notificationTestEvent(1, *now+50, "low"),
	} {
		if err := s.enqueueRiskNotification(t.Context(), event); err != nil {
			t.Fatal(err)
		}
	}
	deliveries := 0
	s.notifications.send = func(context.Context, riskDingTalkDestination, riskNotificationMessage) riskDingTalkReceipt {
		deliveries++
		return riskDingTalkReceipt{Confirmed: true}
	}
	*now += 200
	if err := s.processRiskNotification(t.Context()); err != nil || deliveries != 1 {
		t.Fatalf("stale low verdict cleared newer risk: deliveries=%d err=%v", deliveries, err)
	}
}

func TestRiskNotificationsLatestSeverityUpdatesOrRetractsQueuedRisk(t *testing.T) {
	for _, minimum := range []string{"medium", "high"} {
		t.Run(minimum, func(t *testing.T) {
			s, now := notificationTestService(t, "live")
			config, _ := s.riskNotificationConfig(t.Context())
			config.MinimumLevel = minimum
			if err := s.riskModule().put(t.Context(), riskNotificationConfigKey, config); err != nil {
				t.Fatal(err)
			}
			if err := s.enqueueRiskNotification(t.Context(), notificationTestEvent(1, *now, "high")); err != nil {
				t.Fatal(err)
			}
			if err := s.enqueueRiskNotification(t.Context(), notificationTestEvent(1, *now+1, "medium")); err != nil {
				t.Fatal(err)
			}
			record := notificationTestRecords(t, s)[0]
			if minimum == "high" && record.State != "skipped" {
				t.Fatal("risk below the selected threshold remained sendable")
			}
			if minimum == "medium" && (record.State != "pending" || !strings.Contains(record.Title, "风险用户") ||
				record.Events[0].Level != "medium") {
				t.Fatalf("queued severity did not follow the latest verdict: %+v", record)
			}
		})
	}
}

func TestRiskNotificationsReceiptRetryRateLimitAndRestart(t *testing.T) {
	s, now := notificationTestService(t, "live")
	event := riskNotificationEvent{ID: "action:1:verified", Kind: "action", UserID: 1, Action: "ban", State: "verified", OccurredAt: *now}
	if err := s.enqueueRiskNotification(t.Context(), event); err != nil {
		t.Fatal(err)
	}
	calls := 0
	s.notifications.send = func(_ context.Context, destination riskDingTalkDestination, message riskNotificationMessage) riskDingTalkReceipt {
		calls++
		if destination.Secret == "" || !strings.Contains(message.Title, "封禁已验证") {
			t.Fatal("saved destination or verified result was lost")
		}
		if calls == 1 {
			return riskDingTalkReceipt{Retryable: true}
		}
		return riskDingTalkReceipt{Confirmed: true}
	}
	if err := s.processRiskNotification(t.Context()); err != nil {
		t.Fatal(err)
	}
	record := notificationTestRecords(t, s)[0]
	if record.State != "pending" || record.Attempts != 1 || record.NextAttemptAt != *now+30 {
		t.Fatalf("failed receipt incorrectly marked delivered: %+v", record)
	}
	if err := s.processRiskNotification(t.Context()); err != nil || calls != 1 {
		t.Fatal("retry backoff or dispatch rate limit was bypassed")
	}
	restarted := &dashboardService{config: s.config, now: s.now, risk: s.risk}
	restarted.notifications.send = s.notifications.send
	*now += 30
	if err := restarted.processRiskNotification(t.Context()); err != nil {
		t.Fatal(err)
	}
	record = notificationTestRecords(t, restarted)[0]
	if record.State != "sent" || record.Attempts != 2 || calls != 2 {
		t.Fatalf("pending work did not survive runtime recreation: %+v calls=%d", record, calls)
	}
	var state riskNotificationDelivery
	if _, err := s.riskModule().get(t.Context(), riskNotificationStateKey, &state); err != nil ||
		state.LastSuccess != *now || state.LastError != "" {
		t.Fatalf("confirmed receipt missing: %+v %v", state, err)
	}
}

func TestRiskNotificationsChangedConfigurationSkipsOldQueueAndAllowsNewFacts(t *testing.T) {
	s, now := notificationTestService(t, "live")
	if err := s.enqueueRiskNotification(t.Context(), notificationTestEvent(1, *now, "high")); err != nil {
		t.Fatal(err)
	}
	config, _ := s.riskNotificationConfig(t.Context())
	config.Webhook, config.Revision = "https://oapi.dingtalk.com/robot/send?access_token=new-private-token", 2
	if err := s.riskModule().put(t.Context(), riskNotificationConfigKey, config); err != nil {
		t.Fatal(err)
	}
	if err := s.enqueueRiskNotification(t.Context(), notificationTestEvent(1, *now+1, "high")); err != nil {
		t.Fatal(err)
	}
	calls := 0
	s.notifications.send = func(_ context.Context, destination riskDingTalkDestination, _ riskNotificationMessage) riskDingTalkReceipt {
		calls++
		if !strings.Contains(destination.Webhook, "new-private-token") {
			t.Fatal("new facts used an obsolete destination")
		}
		return riskDingTalkReceipt{Confirmed: true}
	}
	*now += 60
	if err := s.processRiskNotification(t.Context()); err != nil {
		t.Fatal(err)
	}
	records := notificationTestRecords(t, s)
	states := map[int64]string{}
	for _, record := range records {
		states[record.Revision] = record.State
	}
	if len(records) != 2 || calls != 1 || states[1] != "skipped" || states[2] != "sent" {
		t.Fatalf("old payload rerouted or new facts suppressed: %+v calls=%d", records, calls)
	}
}

func TestRiskNotificationsIncidentFlappingIsBoundedAndUrgentActionsGoFirst(t *testing.T) {
	s, now := notificationTestService(t, "live")
	if err := s.enqueueRiskNotification(t.Context(), notificationTestEvent(1, *now, "high")); err != nil {
		t.Fatal(err)
	}
	for cycle := 0; cycle < 10; cycle++ {
		for _, recovered := range []bool{false, true} {
			kind := "system_fault"
			if recovered {
				kind = "system_recovered"
			}
			event := riskNotificationEvent{ID: fmt.Sprintf("logs:%d:%t", cycle, recovered), Kind: kind,
				FaultKey: "logs", OccurredAt: *now, Recovered: recovered}
			if err := s.enqueueRiskNotification(t.Context(), event); err != nil {
				t.Fatal(err)
			}
			*now++
		}
	}
	records := notificationTestRecords(t, s)
	if len(records) != 3 {
		t.Fatalf("one incident produced an unbounded stream of failure/recovery pairs: %d", len(records))
	}
	kinds := []string{}
	s.notifications.send = func(_ context.Context, _ riskDingTalkDestination, message riskNotificationMessage) riskDingTalkReceipt {
		kinds = append(kinds, message.Title)
		return riskDingTalkReceipt{Confirmed: true}
	}
	*now += 100
	if err := s.processRiskNotification(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(kinds) != 1 || strings.Contains(kinds[0], "风险用户") {
		t.Fatalf("urgent system event was blocked behind a risk digest: %+v", kinds)
	}
}

func TestRiskNotificationsResolvedRetryCannotLeakIntoNewGeneration(t *testing.T) {
	s, now := notificationTestService(t, "live")
	if err := s.enqueueRiskNotification(t.Context(), notificationTestEvent(1, *now, "high")); err != nil {
		t.Fatal(err)
	}
	s.notifications.send = func(context.Context, riskDingTalkDestination, riskNotificationMessage) riskDingTalkReceipt {
		return riskDingTalkReceipt{Retryable: true}
	}
	*now += 46
	if err := s.processRiskNotification(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := s.enqueueRiskNotification(t.Context(), notificationTestEvent(1, *now+1, "low")); err != nil {
		t.Fatal(err)
	}
	if err := s.enqueueRiskNotification(t.Context(), notificationTestEvent(1, *now+2, "high")); err != nil {
		t.Fatal(err)
	}
	calls := 0
	s.notifications.send = func(context.Context, riskDingTalkDestination, riskNotificationMessage) riskDingTalkReceipt {
		calls++
		return riskDingTalkReceipt{Confirmed: true}
	}
	*now += 100
	if err := s.processRiskNotification(t.Context()); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("new risk generation was lost or an obsolete retry sent: %d", calls)
	}
	states := map[string]int{}
	for _, record := range notificationTestRecords(t, s) {
		states[record.State]++
	}
	if states["skipped"] != 1 || states["sent"] != 1 {
		t.Fatalf("resolved old retry survived: %+v", states)
	}
}

func TestRiskNotificationsDisabledDoesNotPersistAssessmentState(t *testing.T) {
	s, now := notificationTestService(t, "live")
	config, _ := s.riskNotificationConfig(t.Context())
	config.Enabled = false
	if err := s.riskModule().put(t.Context(), riskNotificationConfigKey, config); err != nil {
		t.Fatal(err)
	}
	if err := s.enqueueRiskNotification(t.Context(), notificationTestEvent(1, *now, "low")); err != nil {
		t.Fatal(err)
	}
	state, err := s.riskModule().list(t.Context(), "notification:dedup:", 0)
	if err != nil || len(state) != 0 || len(notificationTestRecords(t, s)) != 0 {
		t.Fatalf("disabled notifications wrote per-account state: %d %v", len(state), err)
	}
}

func TestRiskNotificationsIncidentRecoveryAndDemoNeverSends(t *testing.T) {
	s, now := notificationTestService(t, "demo")
	s.notifications.send = func(context.Context, riskDingTalkDestination, riskNotificationMessage) riskDingTalkReceipt {
		t.Fatal("demo contacted an external robot")
		return riskDingTalkReceipt{}
	}
	recovery := riskNotificationEvent{ID: "recovery:0", Kind: "system_recovered", FaultKey: "logs", Recovered: true, OccurredAt: *now}
	if err := s.enqueueRiskNotification(t.Context(), recovery); err != nil || len(notificationTestRecords(t, s)) != 0 {
		t.Fatal("recovery without an open incident generated a message")
	}
	fault := riskNotificationEvent{ID: "fault:1", Kind: "system_fault", FaultKey: "logs", OccurredAt: *now}
	if err := s.enqueueRiskNotification(t.Context(), fault); err != nil {
		t.Fatal(err)
	}
	recovery.ID, recovery.OccurredAt = "recovery:1", *now+1
	if err := s.enqueueRiskNotification(t.Context(), recovery); err != nil {
		t.Fatal(err)
	}
	if err := s.processRiskNotification(t.Context()); err != nil {
		t.Fatal(err)
	}
	records := notificationTestRecords(t, s)
	if len(records) != 2 || records[0].State != "preview" || records[1].State != "preview" {
		t.Fatalf("incident recovery missing or demo did not remain preview: %+v", records)
	}
}

func notificationHTTP(s *dashboardService, method, route, body string) *httptest.ResponseRecorder {
	response := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(response)
	c.Request = httptest.NewRequest(method, route, strings.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	switch route {
	case "/config":
		if method == http.MethodPut {
			s.saveRiskNotificationConfigHTTP(c)
		} else {
			s.riskNotificationConfigHTTP(c)
		}
	case "/status":
		s.riskNotificationStatusHTTP(c)
	case "/test":
		s.riskNotificationTestHTTP(c)
	case "/retry":
		s.riskNotificationRetryHTTP(c)
	}
	return response
}

func TestRiskNotificationsConfigurationMasksSecretsAndExplicitClear(t *testing.T) {
	s, _ := notificationTestService(t, "demo")
	response := notificationHTTP(s, http.MethodGet, "/config", "")
	if response.Code != 200 || strings.Contains(response.Body.String(), "fixture-private") {
		t.Fatalf("configuration exposed transport credentials: %d %s", response.Code, response.Body.String())
	}
	config, _ := s.riskNotificationConfig(t.Context())
	config.Webhook, config.Secret = "", ""
	body, _ := json.Marshal(config)
	response = notificationHTTP(s, http.MethodPut, "/config", string(body))
	if response.Code != 200 {
		t.Fatalf("empty credential fields did not preserve saved values: %s", response.Body.String())
	}
	retained, _ := s.riskNotificationConfig(t.Context())
	if retained.Webhook == "" || retained.Secret == "" || retained.Revision != config.Revision {
		t.Fatalf("blank fields unexpectedly changed destination: %+v", publicRiskNotificationConfig(retained))
	}
	var cleared map[string]any
	_ = json.Unmarshal(body, &cleared)
	cleared["enabled"], cleared["clear_webhook"], cleared["clear_secret"] = false, true, true
	body, _ = json.Marshal(cleared)
	response = notificationHTTP(s, http.MethodPut, "/config", string(body))
	saved, _ := s.riskNotificationConfig(t.Context())
	if response.Code != 200 || saved.Webhook != "" || saved.Secret != "" {
		t.Fatalf("explicit credential clear failed: %d", response.Code)
	}
	response = notificationHTTP(s, http.MethodPut, "/config", `{"enabled":true,"site_name":"site","minimum_level":"medium","cooldown_minutes":60}`)
	if response.Code != 400 {
		t.Fatal("enabled an unconfigured robot")
	}
}

func TestRiskNotificationsTestPreviewIsThrottledAndOldReceiptsMasked(t *testing.T) {
	s, now := notificationTestService(t, "demo")
	response := notificationHTTP(s, http.MethodPost, "/test", "{}")
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"preview":true`) ||
		!strings.Contains(response.Body.String(), `"queued":false`) {
		t.Fatalf("demo test was not a preview: %d %s", response.Code, response.Body.String())
	}
	if response := notificationHTTP(s, http.MethodPost, "/test", "{}"); response.Code != http.StatusTooManyRequests {
		t.Fatal("repeated test notification was not throttled")
	}
	if err := s.riskModule().put(t.Context(), riskNotificationStateKey, riskNotificationDelivery{
		Fingerprint: "obsolete-configuration", LastSuccess: *now, LastErrorAt: *now - 1, LastError: "old destination",
	}); err != nil {
		t.Fatal(err)
	}
	response = notificationHTTP(s, http.MethodGet, "/status", "")
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"last_success":0`) ||
		strings.Contains(response.Body.String(), "old destination") {
		t.Fatalf("new config inherited an obsolete receipt: %s", response.Body.String())
	}
}

func TestRiskNotificationsLatestFailureAtSameSecondClearsVerification(t *testing.T) {
	s, now := notificationTestService(t, "live")
	config, _ := s.riskNotificationConfig(t.Context())
	if err := s.riskModule().put(t.Context(), riskNotificationStateKey, riskNotificationDelivery{
		Fingerprint: notificationFingerprint(config), LastSuccess: *now, LastErrorAt: *now,
		LastError: "钉钉未确认投递。",
	}); err != nil {
		t.Fatal(err)
	}
	response := notificationHTTP(s, http.MethodGet, "/status", "")
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"delivery_verified":false`) {
		t.Fatalf("same-second failure reused an obsolete success: %d %s", response.Code, response.Body.String())
	}
}

func TestRiskNotificationsRetryExhaustionAndManualRequeue(t *testing.T) {
	s, now := notificationTestService(t, "live")
	event := riskNotificationEvent{ID: "action:failed", Kind: "action", UserID: 1, Action: "ban", State: "failed", OccurredAt: *now}
	if err := s.enqueueRiskNotification(t.Context(), event); err != nil {
		t.Fatal(err)
	}
	s.notifications.send = func(context.Context, riskDingTalkDestination, riskNotificationMessage) riskDingTalkReceipt {
		return riskDingTalkReceipt{Retryable: true}
	}
	for attempt := 0; attempt < riskNotificationMaxAttempts; attempt++ {
		if err := s.processRiskNotification(t.Context()); err != nil {
			t.Fatal(err)
		}
		*now += 1000
	}
	record := notificationTestRecords(t, s)[0]
	if record.State != "failed" || record.Attempts != riskNotificationMaxAttempts {
		t.Fatalf("automatic retry was not finite: %+v", record)
	}
	response := notificationHTTP(s, http.MethodPost, "/retry", `{"id":"`+record.ID+`"}`)
	if response.Code != 200 || notificationTestRecords(t, s)[0].Attempts != 0 {
		t.Fatalf("explicit failed message retry was rejected: %d %s", response.Code, response.Body.String())
	}
	response = notificationHTTP(s, http.MethodPost, "/retry", `{"id":"`+record.ID+`"}`)
	if response.Code != http.StatusConflict {
		t.Fatal("pending message could be retried twice")
	}
}

func TestRiskNotificationsQueueIndexKeepsOldPendingAndPrunesTerminalHistory(t *testing.T) {
	s, now := notificationTestService(t, "live")
	config, _ := s.riskNotificationConfig(t.Context())
	records := map[string]any{}
	index := riskNotificationIndex{IDs: []string{}}
	for value := 0; value < riskNotificationHistorySize+2; value++ {
		id := fmt.Sprintf("notification-fixture-%04d", value)
		record := riskNotificationOutbox{
			ID: id, State: "sent", Kind: "action", CreatedAt: *now - 100 + int64(value),
			Revision: config.Revision, Fingerprint: notificationFingerprint(config),
		}
		if value == 0 {
			record.State, record.NextAttemptAt = "pending", *now
			record.Events = []riskNotificationEvent{{ID: "action:pending", Kind: "action", State: "failed", Action: "ban", UserID: 1, OccurredAt: *now}}
			record.Title, record.Text = "pending action", "original action"
		}
		index.IDs = append(index.IDs, id)
		records[riskNotificationPrefix+id] = record
	}
	records[riskNotificationIndexKey] = index
	if err := s.riskModule().putMany(t.Context(), records); err != nil {
		t.Fatal(err)
	}
	calls := 0
	s.notifications.send = func(context.Context, riskDingTalkDestination, riskNotificationMessage) riskDingTalkReceipt {
		calls++
		return riskDingTalkReceipt{Confirmed: true}
	}
	if err := s.processRiskNotification(t.Context()); err != nil || calls != 1 {
		t.Fatalf("terminal history starved the oldest pending entry: calls=%d %v", calls, err)
	}
	*now += 10
	if err := s.processRiskNotification(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(notificationTestRecords(t, s)) != riskNotificationHistorySize {
		t.Fatal("terminal notification history was not bounded")
	}
}

func TestRiskNotificationsRoutesRequireOwnerAndCSRF(t *testing.T) {
	s, _ := notificationTestService(t, "demo")
	router := newRouter(s.config, s)
	call := func(method, route, body, cookie, csrf string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, route, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Cookie", cookie)
		if csrf != "" {
			request.Header.Set("X-CSRF-Token", csrf)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	if response := call(http.MethodGet, "/api/risk/notifications/config", "", "", ""); response.Code != 401 {
		t.Fatal("unauthenticated notification settings were readable")
	}
	response := call(http.MethodGet, "/api/auth/session", "", "", "")
	var envelope struct {
		Data struct {
			CSRF string `json:"csrf_token"`
		} `json:"data"`
	}
	_ = json.Unmarshal(response.Body.Bytes(), &envelope)
	cookie := response.Result().Cookies()[0].String()
	response = call(http.MethodPost, "/api/auth/login", `{"username":"root","password":"123456"}`, cookie, envelope.Data.CSRF)
	if response.Code != 200 {
		t.Fatalf("fixture owner login failed: %s", response.Body.String())
	}
	_ = json.Unmarshal(response.Body.Bytes(), &envelope)
	cookie = response.Result().Cookies()[0].String()
	if response := call(http.MethodPost, "/api/risk/notifications/test", "{}", cookie, ""); response.Code != 403 {
		t.Fatal("owner write bypassed CSRF")
	}
	if response := call(http.MethodPost, "/api/risk/notifications/test", "{}", cookie, envelope.Data.CSRF); response.Code != 200 {
		t.Fatalf("authenticated demo preview failed: %d %s", response.Code, response.Body.String())
	}
}

func TestRiskNotificationsRealDatabases(t *testing.T) {
	for _, dialect := range []string{"postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			db := modelStatisticsDatabase(t, dialect)
			now := int64(1800000000)
			config := Config{Mode: "live", Timezone: "UTC"}
			service := &dashboardService{config: config, management: queryDB{db: db, driver: dialect}, now: func() time.Time { return time.Unix(now, 0) }}
			service.risk = newRiskControlStore(service)
			notification := defaultRiskNotificationConfig()
			notification.Enabled, notification.Revision = true, 1
			notification.Webhook = "https://oapi.dingtalk.com/robot/send?access_token=fixture-only"
			if err := service.riskModule().put(t.Context(), riskNotificationConfigKey, notification); err != nil {
				t.Fatal(err)
			}
			if err := service.enqueueRiskNotification(t.Context(), notificationTestEvent(42, now, "high")); err != nil {
				t.Fatal(err)
			}
			restarted := &dashboardService{config: config, management: service.management, now: service.now}
			restarted.risk = newRiskControlStore(restarted)
			restarted.notifications.send = func(context.Context, riskDingTalkDestination, riskNotificationMessage) riskDingTalkReceipt {
				return riskDingTalkReceipt{Confirmed: true}
			}
			now += 46
			if err := restarted.processRiskNotification(t.Context()); err != nil {
				t.Fatal(err)
			}
			records := notificationTestRecords(t, restarted)
			if len(records) != 1 || records[0].State != "sent" || records[0].Attempts != 1 {
				t.Fatalf("real queue did not survive restart and confirm delivery: %+v", records)
			}
			if err := restarted.enqueueRiskNotification(t.Context(), notificationTestEvent(42, now, "high")); err != nil {
				t.Fatal(err)
			}
			if len(notificationTestRecords(t, restarted)) != 1 {
				t.Fatal("persistent dedup failed across a service restart")
			}
			notification.ActivatedAt = now
			if err := restarted.riskModule().put(t.Context(), riskNotificationConfigKey, notification); err != nil {
				t.Fatal(err)
			}
			assessment := riskAssessment{
				ID: "persisted-without-hook", UserID: 99, Level: "high", Score: 70,
				CreatedAt: now, WindowStart: now - 3600, WindowEnd: now,
				Findings: []riskFinding{{ID: "token_fanout_with_burst"}},
			}
			if err := restarted.riskModule().put(t.Context(), "assessment:"+assessment.ID, assessment); err != nil {
				t.Fatal(err)
			}
			now += 2
			if err := restarted.reconcileRiskNotifications(t.Context()); err != nil {
				t.Fatal(err)
			}
			foundRecovered := false
			for _, record := range notificationTestRecords(t, restarted) {
				for _, event := range record.Events {
					foundRecovered = foundRecovered || event.UserID == 99
				}
			}
			if !foundRecovered {
				t.Fatal("durable risk record with a missed enqueue hook was not recovered")
			}
		})
	}
}
