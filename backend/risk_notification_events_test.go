package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func notificationEventTestService(t *testing.T) *dashboardService {
	t.Helper()
	service := riskTestService()
	config := defaultRiskNotificationConfig()
	config.Enabled = true
	config.Webhook = "https://oapi.dingtalk.com/robot/send?access_token=fixture-only-token"
	config.ScanSummaries, config.IPAlerts = true, true
	if err := service.risk.put(t.Context(), riskNotificationConfigKey, config); err != nil {
		t.Fatal(err)
	}
	return service
}

func notificationEventRecords(t *testing.T, service *dashboardService) []riskNotificationOutbox {
	t.Helper()
	records, err := service.riskNotificationRecords(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return records
}

func TestRiskNotificationEventsLinksLocateAccountsWithoutMisroutingDigests(t *testing.T) {
	config := defaultRiskNotificationConfig()
	config.ConsoleURL = "https://admin.example.com"
	first := riskNotificationEvent{
		ID: "assessment:account-42", Kind: "assessment", UserID: 42,
		Level: "high", OccurredAt: 1800000000,
	}
	message, err := renderRiskNotification(config, []riskNotificationEvent{first})
	if err != nil {
		t.Fatal(err)
	}
	accountLink := "https://admin.example.com/risk?user_id=42&view=ai"
	if !strings.Contains(message.Text, "[打开风险后台]("+accountLink+")") {
		t.Fatalf("single-account alert does not locate its account: %s", message.Text)
	}

	second := first
	second.ID, second.UserID = "assessment:account-43", 43
	message, err = renderRiskNotification(config, []riskNotificationEvent{first, second})
	if err != nil {
		t.Fatal(err)
	}
	for _, link := range []string{accountLink, "https://admin.example.com/risk?user_id=43&view=ai"} {
		if !strings.Contains(message.Text, "]("+link+")") {
			t.Fatalf("digest account cannot be opened independently: %s", message.Text)
		}
	}
	if !strings.Contains(message.Text, "[打开风险后台](https://admin.example.com/risk?view=ai)") {
		t.Fatal("multi-account digest footer incorrectly selects one account")
	}

	action := riskNotificationEvent{
		ID: "action:account-42", Kind: "action", UserID: 42,
		Action: "ban", State: "verified", OccurredAt: first.OccurredAt,
	}
	message, err = renderRiskNotification(config, []riskNotificationEvent{action})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(message.Text, "]("+accountLink+")") ||
		!strings.Contains(message.Text, "[打开风险后台](https://admin.example.com/risk?ban_view=history&view=actions)") {
		t.Fatalf("action alert lost its account or action-history destination: %s", message.Text)
	}
}

func TestRiskNotificationEventsRenderClearBoundedRiskDigest(t *testing.T) {
	config := defaultRiskNotificationConfig()
	config.SiteName, config.Timezone, config.ConsoleURL = "示例站点", "Asia/Shanghai", "https://admin.example.com"
	events := make([]riskNotificationEvent, 12)
	for index := range events {
		events[index] = riskNotificationEvent{
			ID: fmt.Sprintf("assessment:private-id-%d", index), Kind: "assessment", UserID: int64(index + 101),
			Level: "medium", Score: 30, FindingIDs: []string{"shared_token_accounts"},
			OccurredAt: 1800000000, WindowStart: 1799996400, WindowEnd: 1800000000,
			Summary: "private-password raw-email@example.com 203.0.113.88",
		}
	}
	events[0].Level = "high"
	message, err := renderRiskNotification(config, events)
	if err != nil {
		t.Fatal(err)
	}
	if message.Title != "[高风险待复核] 示例站点 · 12个账号" ||
		!strings.Contains(message.Text, "等待人工复核") ||
		strings.Count(message.Text, "- 账号 **#") != 10 ||
		!strings.Contains(message.Text, "其余 2 个账号") ||
		!strings.Contains(message.Text, "Asia/Shanghai") ||
		!strings.Contains(message.Text, "https://admin.example.com/risk?") {
		t.Fatalf("risk digest presentation changed: %+v", message)
	}
	for _, hidden := range []string{"private-password", "raw-email", "203.0.113.88", "private-id-", "| ---"} {
		if strings.Contains(message.Text, hidden) {
			t.Fatalf("outbound template contains private or wide-table text: %s", hidden)
		}
	}
	if len(message.Text) > 12000 {
		t.Fatal("bounded risk digest exceeded message budget")
	}
}

func TestRiskNotificationEventsEscapeOperatorTextAndDoNotLeakEventInput(t *testing.T) {
	config := defaultRiskNotificationConfig()
	config.SiteName = "site\n[click](https://bad.example) @all"
	config.ConsoleURL = "https://admin.example.com/base)test"
	config.Timezone = "invalid-timezone"
	message, err := renderRiskNotification(config, []riskNotificationEvent{{
		ID: "raw-internal-reference", Kind: "system_fault", FaultKey: "log_sync", OccurredAt: 1800000000,
		Summary: "db-password=secret raw-user@example.com api-key",
	}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(message.Title, "\n") || strings.Contains(message.Text, "[click](https://bad.example)") ||
		strings.Contains(message.Text, " @all") || strings.Contains(message.Text, "base)test/risk") ||
		!strings.Contains(message.Text, "%29") || !strings.Contains(message.Text, "UTC") {
		t.Fatalf("unsafe operator text or URL escaped its field: %+v", message)
	}
	for _, secret := range []string{"db-password", "raw-user", "api-key", "raw-internal-reference"} {
		if strings.Contains(message.Text, secret) {
			t.Fatalf("private event input entered outbound text: %s", secret)
		}
	}
}

func TestRiskNotificationEventsActionsRequireOwnedVerifiedTransition(t *testing.T) {
	verified := riskAction{
		ID: "action-a", UserID: 101, Action: "ban", State: "verified", OwnsTransition: true,
		Before: riskUserState{Status: 1}, After: riskUserState{Status: 2}, UpdatedAt: 1800000000,
		Reason: "private operator reason and credential",
	}
	event, ok := actionRiskNotification(verified)
	if !ok {
		t.Fatal("verified transition did not produce an event")
	}
	config := defaultRiskNotificationConfig()
	message, err := renderRiskNotification(config, []riskNotificationEvent{event})
	if err != nil || !strings.HasPrefix(message.Title, "[封禁已验证]") || strings.Contains(message.Text, verified.Reason) {
		t.Fatalf("verified action message incorrect: %+v %v", message, err)
	}
	for _, state := range []string{"prepared", "executing", "noop", "released"} {
		record := verified
		record.State = state
		if _, relevant := actionRiskNotification(record); relevant {
			t.Fatalf("nonfinal action was announced: %s", state)
		}
	}
	verified.OwnsTransition = false
	if _, relevant := actionRiskNotification(verified); relevant {
		t.Fatal("unowned state change was announced as verified")
	}
	for _, state := range []string{"uncertain", "conflict", "failed"} {
		record := verified
		record.State = state
		event, relevant := actionRiskNotification(record)
		if !relevant {
			t.Fatal("unverified action outcome was lost")
		}
		message, err := renderRiskNotification(config, []riskNotificationEvent{event})
		if err != nil || strings.Contains(message.Title, "已验证") || strings.Contains(message.Text, "上游账号状态已读取验证") {
			t.Fatalf("uncertain action became success: %+v %v", message, err)
		}
	}
}

func TestRiskNotificationEventsDurableActionsEnqueueAfterActualOutcome(t *testing.T) {
	service := notificationEventTestService(t)
	state, calls := riskTestUser(service, 1)
	ctx := t.Context()
	banned, err := service.performRiskUserAction(ctx, 101, "ban", "private reason", "admin", "notify-ban")
	if err != nil || state.Status != 2 || *calls != 1 {
		t.Fatalf("actual action failed: %+v %v", banned, err)
	}
	first := notificationEventRecords(t, service)
	if len(first) != 1 || first[0].Events[0].State != "verified" ||
		!strings.Contains(first[0].Title, "封禁已验证") || first[0].State != "preview" {
		t.Fatalf("durable verified action notification missing: %+v", first)
	}
	if _, err := service.performRiskUserAction(ctx, 101, "ban", "private reason", "admin", "notify-ban"); err != nil {
		t.Fatal(err)
	}
	if len(notificationEventRecords(t, service)) != 1 {
		t.Fatal("idempotent action replay duplicated its notification")
	}
	if _, err := service.performRiskUserAction(ctx, 101, "unban", "resolved", "admin", "notify-unban"); err != nil {
		t.Fatal(err)
	}
	records := notificationEventRecords(t, service)
	if len(records) != 2 {
		t.Fatalf("confirmed release notification missing: %+v", records)
	}
	found := false
	for _, record := range records {
		found = found || strings.Contains(record.Title, "解封已验证")
	}
	if !found {
		t.Fatal("release was not labeled with its verified outcome")
	}

	failed := notificationEventTestService(t)
	riskTestUser(failed, 1)
	failed.risk.setUser = func(context.Context, int64, bool, string) error {
		return errors.New("upstream credential must stay private")
	}
	if _, err := failed.performRiskUserAction(ctx, 101, "ban", "reason", "admin", "notify-failed"); riskTestCode(err) != 502 {
		t.Fatalf("upstream action changed behavior: %v", err)
	}
	failures := notificationEventRecords(t, failed)
	if len(failures) != 1 || !strings.Contains(failures[0].Title, "处置未完成") ||
		strings.Contains(failures[0].Text, "credential") {
		t.Fatalf("failed action privacy/outcome incorrect: %+v", failures)
	}
}

func TestRiskNotificationEventsAssessmentPersistenceAndExclusions(t *testing.T) {
	service := notificationEventTestService(t)
	state, _ := riskTestUser(service, 1)
	config := defaultRiskConfig()
	config.MinRequests, config.MaxRequestsPerMinute, config.ConcurrentTokenIPs = 2, 5, 3
	end := service.now().Unix()
	for index := 0; index < 6; index++ {
		event := networkTestEvent(fmt.Sprintf("notify-call-%d", index), networkSourceCall,
			fmt.Sprintf("8.8.8.%d", index%3+1), state.ID, 9)
		event.OccurredAt = end - 10
		addNetworkTestEvent(t, service.network, event)
	}
	assessment, err := service.assessRiskUser(t.Context(), state.ID, config, "durable-assessment", end)
	if err != nil || assessment.Level != "high" {
		t.Fatalf("real rule assessment did not finish: %+v %v", assessment, err)
	}
	var persisted riskAssessment
	if found, err := service.risk.get(t.Context(), "assessment:"+assessment.ID, &persisted); err != nil || !found {
		t.Fatalf("notification preceded a durable assessment: %v", err)
	}
	records := notificationEventRecords(t, service)
	if len(records) != 1 || records[0].Events[0].UserID != state.ID {
		t.Fatalf("durable risk notification missing: %+v", records)
	}
	state.Role = 10
	excluded, err := service.assessRiskUser(t.Context(), state.ID, config, "admin-assessment", end+1)
	if err != nil || !excluded.Whitelisted {
		t.Fatalf("admin protection changed: %+v %v", excluded, err)
	}
	if event := assessmentRiskNotification(excluded); event.Level != "low" || event.State != "excluded" {
		t.Fatalf("excluded account could alert as a risk account: %+v", event)
	}
	assessment.Review = &riskReviewRecord{Status: "false_positive"}
	if event := assessmentRiskNotification(assessment); event.Level != "low" {
		t.Fatal("a reviewed false positive did not reset risk notification state")
	}
}

func TestRiskNotificationEventsQueueFailureNeverChangesSuccessfulAction(t *testing.T) {
	service := riskTestService()
	state, calls := riskTestUser(service, 1)
	service.risk.docs[riskNotificationConfigKey] = json.RawMessage("{invalid notification configuration")
	result, err := service.performRiskUserAction(t.Context(), 101, "ban", "reason", "admin", "queue-failure")
	if err != nil || state.Status != 2 || *calls != 1 || result["action"].(riskAction).State != "verified" {
		t.Fatalf("notification failure changed the durable business outcome: %+v %v", result, err)
	}
}

func TestRiskNotificationEventsSystemRecoveryNeedsPriorFailureAndKeepsSummarySafe(t *testing.T) {
	service := notificationEventTestService(t)
	service.notifyRiskIncident(t.Context(), "log_sync", true, "initial-healthy", false)
	if len(notificationEventRecords(t, service)) != 0 {
		t.Fatal("initial healthy state generated a recovery alert")
	}
	service.notifyRiskIncident(t.Context(), "log_sync", false, "sync-failed", false)
	service.notifyRiskIncident(t.Context(), "log_sync", false, "sync-failed-again", false)
	service.notifyRiskIncident(t.Context(), "log_sync", true, "sync-restored", false)
	records := notificationEventRecords(t, service)
	if len(records) != 2 {
		t.Fatalf("failure/recovery lifecycle was not deduplicated: %+v", records)
	}
	failure, recovery := false, false
	for _, record := range records {
		failure = failure || record.Kind == "system_fault"
		recovery = recovery || record.Kind == "system_recovered"
	}
	if !failure || !recovery {
		t.Fatal("failure and recovery were conflated")
	}
	job := riskScanJob{ID: "job-secret", Config: defaultRiskConfig(), Scanned: 8, Assessed: 7,
		Errors: []string{"private upstream token"}, WindowEnd: time.Unix(1800000000, 0).Unix(), UpdatedAt: 1800000000}
	event := scanRiskNotification(job)
	message, err := renderRiskNotification(defaultRiskNotificationConfig(), []riskNotificationEvent{event})
	if err != nil || event.Kind != "scan_failed" || !strings.Contains(message.Title, "扫描需检查") ||
		strings.Contains(message.Text, "private upstream token") || !strings.Contains(message.Text, "异常项 1") {
		t.Fatalf("partial scan notification misrepresented the result: %+v %v", message, err)
	}
}

func TestRiskNotificationEventsReplayRecoversMissedHookAndClosedSecondUpdates(t *testing.T) {
	service := notificationEventTestService(t)
	base := service.now().Unix()
	config, err := service.riskNotificationConfig(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	config.ActivatedAt, config.Revision = base-100, 7
	if err := service.risk.put(t.Context(), riskNotificationConfigKey, config); err != nil {
		t.Fatal(err)
	}
	save := func(id string, user, at, updated int64) {
		t.Helper()
		service.now = func() time.Time { return time.Unix(updated, 0) }
		assessment := riskAssessment{ID: id, UserID: user, CreatedAt: at,
			WindowStart: at - 60, WindowEnd: at, Level: "high",
			Findings: []riskFinding{{ID: "shared_token_accounts"}}}
		if err := service.risk.put(t.Context(), "assessment:"+id, assessment); err != nil {
			t.Fatal(err)
		}
	}
	save("before-activation", 100, base-200, base-200)
	save("z-missed-hook", 101, base-10, base-10)
	service.now = func() time.Time { return time.Unix(base+1, 0) }
	if err := service.reconcileRiskNotificationSource(t.Context(), config, "assessment:", base); err != nil {
		t.Fatal(err)
	}
	records := notificationEventRecords(t, service)
	if len(records) != 1 || records[0].Events[0].UserID != 101 {
		t.Fatalf("missed source hook was not recovered or old history leaked: %+v", records)
	}
	// This later commit has the same source second and a smaller lexical key.
	// The overlap must revisit that closed second rather than skipping it.
	save("a-late-commit", 102, base-10, base-10)
	service.now = func() time.Time { return time.Unix(base+2, 0) }
	resumed := riskTestService()
	resumed.now = service.now
	resumed.risk.docs, resumed.risk.updated = service.risk.docs, service.risk.updated
	if err := resumed.reconcileRiskNotificationSource(t.Context(), config, "assessment:", base+1); err != nil {
		t.Fatal(err)
	}
	records = notificationEventRecords(t, resumed)
	if len(records) != 2 {
		t.Fatalf("restart/overlap either duplicated or skipped a source event: %+v", records)
	}
	for _, record := range records {
		if record.State != "preview" || record.Events[0].UserID == 100 {
			t.Fatalf("source replay sent externally or included pre-activation history: %+v", record)
		}
	}
}

func TestRiskNotificationEventsReplayReviewUsesCurrentReviewTime(t *testing.T) {
	assessment := riskAssessment{
		ID: "original-assessment", UserID: 101, CreatedAt: 100, WindowStart: 40, WindowEnd: 100,
		Level: "high", Review: &riskReviewRecord{ID: "review-after-enable", Status: "false_positive", CreatedAt: 200},
	}
	payload, _ := json.Marshal(assessment)
	event, relevant, err := notificationReplayEvent("assessment:", riskNotificationReplayRecord{Payload: payload, UpdatedAt: 200})
	if err != nil || !relevant || event.Level != "low" || event.OccurredAt != 200 ||
		event.ID != "assessment-review:review-after-enable" {
		t.Fatalf("review reset was replayed as stale risk: %+v %v", event, err)
	}
}

func TestRiskNotificationEventsReplayHonorsKeysetBatchAndDoesNotSendInDemo(t *testing.T) {
	service := notificationEventTestService(t)
	base := service.now().Unix()
	for index := 0; index < 501; index++ {
		key := fmt.Sprintf("assessment:%04d", index)
		service.risk.docs[key] = json.RawMessage(`{"id":"fixture"}`)
		service.risk.updated[key] = base - 1
	}
	records, err := service.riskNotificationReplayRecords(t.Context(), "assessment:", base-10, base,
		riskNotificationReplayCursor{At: base - 10})
	if err != nil || len(records) != 500 {
		t.Fatalf("source replay ignored its batch cap: %d %v", len(records), err)
	}
	last := records[len(records)-1]
	next, err := service.riskNotificationReplayRecords(t.Context(), "assessment:", base-10, base,
		riskNotificationReplayCursor{At: last.UpdatedAt, Key: last.Key})
	if err != nil || len(next) != 1 || next[0].Key == last.Key {
		t.Fatalf("keyset continuation lost the same-second boundary: %+v %v", next, err)
	}
	if err := service.reconcileRiskNotifications(t.Context()); err != nil || len(notificationEventRecords(t, service)) != 0 {
		t.Fatalf("demo scheduler replayed source records: %v", err)
	}
}

func TestRiskNotificationEventsConsoleLinksUseSupportedViews(t *testing.T) {
	tests := map[string][]string{
		"assessment":    {"view=ai", "user_id=101"},
		"scan_complete": {"view=ai", "review=jobs"},
		"action":        {"view=actions", "ban_view=history"},
		"system_fault":  {"view=notifications"},
	}
	for kind, fragments := range tests {
		link := riskNotificationLink("https://admin.example.com", kind, 101)
		for _, fragment := range fragments {
			if !strings.Contains(link, fragment) {
				t.Fatalf("notification link misses supported destination %s: %s", fragment, link)
			}
		}
		if strings.Contains(link, "view=review") || kind != "assessment" && strings.Contains(link, "user_id=") {
			t.Fatalf("notification claims an unsupported detail link: %s", link)
		}
	}
}

func TestRiskNotificationEventsRealDatabases(t *testing.T) {
	for _, dialect := range []string{"postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			db := modelStatisticsDatabase(t, dialect)
			service := riskTestService()
			base := service.now().Unix()
			service.config.Mode = "live"
			service.management = queryDB{db: db, driver: dialect}
			service.risk = newRiskControlStore(service)
			config := defaultRiskNotificationConfig()
			config.Enabled, config.Revision, config.ActivatedAt = true, 1, base-100
			config.Webhook = "https://oapi.dingtalk.com/robot/send?access_token=fixture-only-token"
			if err := service.risk.put(t.Context(), riskNotificationConfigKey, config); err != nil {
				t.Fatal(err)
			}
			save := func(id string, user, at int64) {
				t.Helper()
				event := riskAssessment{ID: id, UserID: user, CreatedAt: at,
					WindowStart: at - 60, WindowEnd: at, Level: "high",
					Findings: []riskFinding{{ID: "shared_token_accounts"}}}
				if err := service.risk.put(t.Context(), "assessment:"+id, event); err != nil {
					t.Fatal(err)
				}
			}
			save("before-activation", 99, base-200)
			save("z-missed-hook", 101, base-10)
			var original string
			if err := service.management.queryRow(t.Context(),
				"SELECT payload FROM siteadmin_risk_state WHERE state_key=?", "assessment:z-missed-hook").Scan(&original); err != nil {
				t.Fatal(err)
			}
			service.now = func() time.Time { return time.Unix(base+2, 0) }
			if err := service.reconcileRiskNotifications(t.Context()); err != nil {
				t.Fatal(err)
			}
			records := notificationEventRecords(t, service)
			if len(records) != 1 || len(records[0].Events) != 1 ||
				records[0].Events[0].UserID != 101 || records[0].State != "pending" {
				t.Fatalf("real durable replay missed the source or read old history: %+v", records)
			}
			// The later commit deliberately uses the same source second and a
			// smaller key, as can happen after a slow source transaction.
			service.now = func() time.Time { return time.Unix(base, 0) }
			save("a-late-commit", 102, base-9)
			resumed := riskTestService()
			resumed.config.Mode, resumed.management = "live", service.management
			resumed.now = func() time.Time { return time.Unix(base+3, 0) }
			resumed.risk = newRiskControlStore(resumed)
			if err := resumed.reconcileRiskNotifications(t.Context()); err != nil {
				t.Fatal(err)
			}
			records = notificationEventRecords(t, resumed)
			accounts := map[int64]bool{}
			for _, record := range records {
				for _, event := range record.Events {
					accounts[event.UserID] = true
				}
			}
			if len(accounts) != 2 || !accounts[101] || !accounts[102] || accounts[99] {
				t.Fatalf("real restart/keyset replay duplicated or lost accounts: %+v", records)
			}
			var stored string
			if err := resumed.management.queryRow(t.Context(),
				"SELECT payload FROM siteadmin_risk_state WHERE state_key=?", "assessment:z-missed-hook").Scan(&stored); err != nil ||
				stored != original {
				t.Fatalf("replay modified its persisted business source: %v", err)
			}
			if err := resumed.reconcileRiskNotifications(t.Context()); err != nil {
				t.Fatal(err)
			}
			repeated := notificationEventRecords(t, resumed)
			if len(repeated) != len(records) {
				t.Fatal("replaying an unchanged SQL source duplicated a notification")
			}
		})
	}
}
