package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

type riskNotificationReplayCursor struct {
	At  int64  `json:"at"`
	Key string `json:"key"`
}

type riskNotificationReplayRecord struct {
	Key       string
	Payload   json.RawMessage
	UpdatedAt int64
}

type riskNotificationEvent struct {
	ID          string   `json:"id"`
	Kind        string   `json:"kind"`
	UserID      int64    `json:"user_id,omitempty"`
	Level       string   `json:"level,omitempty"`
	FindingIDs  []string `json:"finding_ids,omitempty"`
	Score       int      `json:"score,omitempty"`
	OccurredAt  int64    `json:"occurred_at"`
	WindowStart int64    `json:"window_start,omitempty"`
	WindowEnd   int64    `json:"window_end,omitempty"`
	JobID       string   `json:"job_id,omitempty"`
	ActionID    string   `json:"action_id,omitempty"`
	Action      string   `json:"action,omitempty"`
	State       string   `json:"state,omitempty"`
	Summary     string   `json:"summary,omitempty"`
	Scanned     int      `json:"scanned,omitempty"`
	Assessed    int      `json:"assessed,omitempty"`
	Banned      int      `json:"banned,omitempty"`
	Errors      int      `json:"errors,omitempty"`
	FaultKey    string   `json:"fault_key,omitempty"`
	Recovered   bool     `json:"recovered,omitempty"`
}

var riskNotificationFindingNames = map[string]string{
	"token_fanout_with_burst":          "调用突增且同令牌多出口",
	"repeated_login_failures":          "历史登录失败较多",
	"claimed_account_login_failures":   "历史未认证尝试较多",
	"login_failures_and_new_browser":   "失败后出现新浏览器",
	"shared_verified_browser_accounts": "历史浏览器关联多账号",
	"shared_token_accounts":            "共享令牌关联多账号",
	"call_failure_rate_spike":          "调用失败率突增",
	"quota_consumption_spike":          "额度消耗突增",
	"model_failure_concentration":      "模型失败率突增",
	"ai_multi_account_suspected":       "AI 疑似一人多号，待人工复核",
}

// Only durable assessments produce alert facts; arbitrary AI explanations and
// request metadata never enter the outbound event.
func assessmentRiskNotification(assessment riskAssessment) riskNotificationEvent {
	ids := make([]string, 0, len(assessment.Findings))
	for _, finding := range assessment.Findings {
		ids = append(ids, finding.ID)
	}
	sort.Strings(ids)
	event := riskNotificationEvent{
		ID: "assessment:" + assessment.ID, Kind: "assessment", UserID: assessment.UserID,
		Level: assessment.Level, Score: assessment.Score, FindingIDs: ids,
		OccurredAt: assessment.CreatedAt, WindowStart: assessment.WindowStart, WindowEnd: assessment.WindowEnd,
		State: "review",
	}
	if riskAssessmentMultiAccountSuspected(assessment) {
		event.FindingIDs = append(event.FindingIDs, "ai_multi_account_suspected")
		sort.Strings(event.FindingIDs)
		if event.Level != "high" {
			event.Level = "medium"
		}
		event.WindowStart, event.WindowEnd = assessment.MultiAccountWindowStart, assessment.MultiAccountWindowEnd
	}
	if event.OccurredAt <= 0 {
		event.OccurredAt = assessment.WindowEnd
	}
	if assessment.Whitelisted || assessment.Review != nil && assessment.Review.Status == "false_positive" {
		event.Level, event.State = "low", "excluded"
		if assessment.Review != nil && assessment.Review.Status == "false_positive" {
			event.ID = "assessment-review:" + assessment.Review.ID
			event.OccurredAt = max(event.OccurredAt, assessment.Review.CreatedAt)
		}
	}
	return event
}

func actionRiskNotification(action riskAction) (riskNotificationEvent, bool) {
	switch action.State {
	case "verified":
		if !action.OwnsTransition || action.Before.Status == action.After.Status {
			return riskNotificationEvent{}, false
		}
	case "failed", "uncertain", "conflict":
	default:
		return riskNotificationEvent{}, false
	}
	return riskNotificationEvent{
		ID: "action:" + action.ID + ":" + action.State, Kind: "action",
		UserID: action.UserID, ActionID: action.ID, Action: action.Action, State: action.State,
		OccurredAt: action.UpdatedAt,
	}, true
}

func scanRiskNotification(job riskScanJob) riskNotificationEvent {
	kind, state := "scan_complete", "complete"
	if len(job.Errors) > 0 {
		kind, state = "scan_failed", "partial"
	}
	event := riskNotificationEvent{
		ID: "scan:" + job.ID + ":complete", Kind: kind, JobID: job.ID, State: state,
		OccurredAt: job.UpdatedAt, WindowStart: job.WindowEnd - job.Config.WindowSeconds,
		WindowEnd: job.WindowEnd, Scanned: job.Scanned, Assessed: job.Assessed,
		Banned: job.Banned, Errors: len(job.Errors),
	}
	if kind == "scan_failed" {
		event.FaultKey = "risk_scan"
	}
	return event
}

func (s *dashboardService) notifyRiskEvent(ctx context.Context, event riskNotificationEvent) {
	if event.ID == "" {
		return
	}
	// Client cancellation must not lose the fact after its business record has
	// committed. Queue persistence is bounded and cannot change that outcome.
	queueCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if err := s.enqueueRiskNotification(queueCtx, event); err != nil {
		log.Printf("risk notification enqueue unavailable; durable source replay will retry eligible records")
	}
}

func (s *dashboardService) notifyRiskAssessment(ctx context.Context, assessment riskAssessment) {
	s.notifyRiskEvent(ctx, assessmentRiskNotification(assessment))
	switch assessment.AI.Status {
	case "unavailable", "invalid", "unconfigured":
		s.notifyRiskIncident(ctx, "ai_assessment", false, assessment.ID, false)
	case "assessed":
		s.notifyRiskIncident(ctx, "ai_assessment", assessment.AI.RiskLevel != "unknown", assessment.ID, false)
	}
}

func (s *dashboardService) notifyRiskAction(ctx context.Context, action riskAction) {
	if event, relevant := actionRiskNotification(action); relevant {
		s.notifyRiskEvent(ctx, event)
	}
}

func (s *dashboardService) notifyRiskIncident(ctx context.Context, key string, recovered bool, reference string, ipMaintenance bool) {
	kind := "system_fault"
	if ipMaintenance {
		kind = "ip_fault"
	}
	if recovered {
		kind = strings.TrimSuffix(kind, "_fault") + "_recovered"
	}
	digest := sha256.Sum256([]byte(reference))
	s.notifyRiskEvent(ctx, riskNotificationEvent{
		ID: kind + ":" + key + ":" + hex.EncodeToString(digest[:12]), Kind: kind,
		FaultKey: key, Recovered: recovered, OccurredAt: userClock(s).Unix(),
	})
}

func (s *dashboardService) riskNotificationReplayRecords(ctx context.Context, prefix string, floor, horizon int64, cursor riskNotificationReplayCursor) ([]riskNotificationReplayRecord, error) {
	const limit = 500
	store := s.riskModule()
	if store.service.config.Mode == "demo" {
		store.mu.Lock()
		defer store.mu.Unlock()
		records := []riskNotificationReplayRecord{}
		for key, payload := range store.docs {
			at := store.updated[key]
			if !strings.HasPrefix(key, prefix) || at < floor || at > horizon ||
				at < cursor.At || at == cursor.At && key <= cursor.Key {
				continue
			}
			records = append(records, riskNotificationReplayRecord{
				Key: key, Payload: append(json.RawMessage(nil), payload...), UpdatedAt: at,
			})
		}
		sort.Slice(records, func(i, j int) bool {
			if records[i].UpdatedAt != records[j].UpdatedAt {
				return records[i].UpdatedAt < records[j].UpdatedAt
			}
			return records[i].Key < records[j].Key
		})
		return records[:min(limit, len(records))], nil
	}
	rows, err := s.management.query(ctx, `SELECT state_key,payload,updated_at FROM siteadmin_risk_state
		WHERE state_key LIKE ? AND updated_at>=? AND updated_at<=?
		AND (updated_at>? OR (updated_at=? AND state_key>?))
		ORDER BY updated_at,state_key LIMIT 500`, prefix+"%", floor, horizon, cursor.At, cursor.At, cursor.Key)
	if err != nil {
		return nil, errors.New("notification source records could not be read")
	}
	defer rows.Close()
	records := []riskNotificationReplayRecord{}
	for rows.Next() {
		var record riskNotificationReplayRecord
		var payload []byte
		if err := rows.Scan(&record.Key, &payload, &record.UpdatedAt); err != nil {
			return nil, errors.New("notification source record could not be decoded")
		}
		record.Payload = payload
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.New("notification source record iteration did not complete")
	}
	return records, nil
}

func notificationReplayEvent(prefix string, record riskNotificationReplayRecord) (riskNotificationEvent, bool, error) {
	switch prefix {
	case "assessment:":
		var assessment riskAssessment
		if json.Unmarshal(record.Payload, &assessment) != nil || assessment.ID == "" || assessment.UserID <= 0 {
			return riskNotificationEvent{}, false, errors.New("saved notification assessment is invalid")
		}
		return assessmentRiskNotification(assessment), true, nil
	case "action:":
		var action riskAction
		if json.Unmarshal(record.Payload, &action) != nil || action.ID == "" || action.UserID <= 0 {
			return riskNotificationEvent{}, false, errors.New("saved notification action is invalid")
		}
		event, relevant := actionRiskNotification(action)
		return event, relevant, nil
	case "job:":
		var job riskScanJob
		if json.Unmarshal(record.Payload, &job) != nil || job.ID == "" {
			return riskNotificationEvent{}, false, errors.New("saved notification scan is invalid")
		}
		if job.State != "complete" {
			return riskNotificationEvent{}, false, nil
		}
		return scanRiskNotification(job), true, nil
	}
	return riskNotificationEvent{}, false, errors.New("unsupported notification source")
}

func (s *dashboardService) reconcileRiskNotificationSource(ctx context.Context, config riskNotificationConfig, prefix string, horizon int64) error {
	store := s.riskModule()
	key := "notification:replay:" + strconv.FormatInt(config.Revision, 10) + ":" + strings.TrimSuffix(prefix, ":")
	cursor := riskNotificationReplayCursor{At: config.ActivatedAt}
	if _, err := store.get(ctx, key, &cursor); err != nil {
		return err
	}
	if cursor.At < config.ActivatedAt {
		cursor = riskNotificationReplayCursor{At: config.ActivatedAt}
	}
	records, err := s.riskNotificationReplayRecords(ctx, prefix, config.ActivatedAt, horizon, cursor)
	if err != nil {
		return err
	}
	for _, record := range records {
		if err := ctx.Err(); err != nil {
			return err
		}
		event, relevant, err := notificationReplayEvent(prefix, record)
		if err != nil {
			return err
		}
		if relevant {
			if err := s.enqueueRiskNotification(ctx, event); err != nil {
				return err
			}
		}
		cursor.At, cursor.Key = record.UpdatedAt, record.Key
		if err := store.put(ctx, key, cursor); err != nil {
			return err
		}
	}
	if len(records) < 500 {
		// Replay a short closed-second overlap: a source transaction can commit
		// after its timestamp was captured, or update an earlier lexical key.
		cursor = riskNotificationReplayCursor{At: max(config.ActivatedAt, horizon-60)}
	}
	return store.put(ctx, key, cursor)
}

func (s *dashboardService) reconcileRiskNotifications(ctx context.Context) error {
	if s.config.Mode == "demo" {
		return nil
	}
	config, err := s.riskNotificationConfig(ctx)
	if err != nil || !config.Enabled || config.ActivatedAt <= 0 {
		return err
	}
	store, owner := s.riskModule(), riskID("notification-replay")
	held, err := store.acquire(ctx, "notification-reconcile", owner, 60)
	if err != nil || !held {
		return err
	}
	defer store.release(context.Background(), "notification-reconcile", owner)
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	horizon := store.now().Unix() - 1
	if horizon < config.ActivatedAt {
		return nil
	}
	for _, prefix := range []string{"assessment:", "action:", "job:"} {
		if err := s.reconcileRiskNotificationSource(ctx, config, prefix, horizon); err != nil {
			return err
		}
	}
	return nil
}

func riskNotificationPlainText(raw string, limit int) string {
	var output strings.Builder
	count := 0
	for _, value := range raw {
		if count >= limit {
			output.WriteString("...")
			break
		}
		if unicode.IsControl(value) || value == '\u2028' || value == '\u2029' {
			value = ' '
		}
		output.WriteRune(value)
		count++
	}
	return strings.Join(strings.Fields(output.String()), " ")
}

func riskNotificationText(raw string, limit int) string {
	raw = riskNotificationPlainText(raw, limit)
	var output strings.Builder
	for _, value := range raw {
		if strings.ContainsRune("\\`*_{}[]()#+-.!>|@<", value) {
			output.WriteByte('\\')
		}
		output.WriteRune(value)
	}
	return output.String()
}

func riskNotificationEventReference(id string) string {
	digest := sha256.Sum256([]byte(id))
	return hex.EncodeToString(digest[:6])
}

func riskNotificationTime(at int64, location *time.Location) string {
	if at <= 0 {
		return "未记录"
	}
	return time.Unix(at, 0).In(location).Format("01-02 15:04")
}

func riskNotificationLink(console, kind string, userID int64) string {
	base, err := url.Parse(console)
	if err != nil || base.Scheme != "https" && base.Scheme != "http" || base.Host == "" ||
		base.User != nil || base.RawQuery != "" || base.Fragment != "" ||
		strings.ContainsAny(console, "\r\n\t") {
		return ""
	}
	base.Path = strings.TrimRight(base.Path, "/") + "/risk"
	query := url.Values{"view": {"notifications"}}
	if kind == "assessment" {
		query.Set("view", "ai")
		if userID > 0 {
			query.Set("user_id", strconv.FormatInt(userID, 10))
		}
	} else if kind == "scan_complete" || kind == "scan_failed" {
		query.Set("view", "ai")
		query.Set("review", "jobs")
	} else if kind == "action" {
		query.Set("view", "actions")
		query.Set("ban_view", "history")
	}
	base.RawQuery = query.Encode()
	// Markdown destinations must not be closed by operator-supplied URL text.
	return strings.NewReplacer("(", "%28", ")", "%29", "[", "%5B", "]", "%5D", "<", "%3C", ">", "%3E").Replace(base.String())
}

func renderRiskNotification(config riskNotificationConfig, events []riskNotificationEvent) (riskNotificationMessage, error) {
	if len(events) == 0 {
		return riskNotificationMessage{}, errors.New("notification has no event")
	}
	location, err := time.LoadLocation(config.Timezone)
	if err != nil {
		location = time.UTC
	}
	kind := events[0].Kind
	for _, event := range events {
		if event.Kind != kind {
			return riskNotificationMessage{}, errors.New("notification events must have one kind")
		}
	}
	site := strings.TrimSpace(config.SiteName)
	if site == "" {
		site = "云岚站长后台"
	}
	site = riskNotificationPlainText(site, 32)
	first := events[0]
	footerUserID := int64(0)
	windowStart, windowEnd, occurredAt := int64(0), int64(0), first.OccurredAt
	references := make([]string, 0, len(events))
	for _, event := range events {
		if event.WindowStart > 0 && event.WindowEnd > event.WindowStart {
			if windowStart == 0 || event.WindowStart < windowStart {
				windowStart = event.WindowStart
			}
			windowEnd = max(windowEnd, event.WindowEnd)
		}
		occurredAt = max(occurredAt, event.OccurredAt)
		references = append(references, event.ID)
	}
	sort.Strings(references)
	title, outcome := "", ""
	lines := []string{}
	switch kind {
	case "assessment":
		prefix := "风险待复核"
		accounts := map[int64]bool{}
		for _, event := range events {
			if event.UserID <= 0 || event.Level != "medium" && event.Level != "high" {
				return riskNotificationMessage{}, errors.New("risk digest needs medium or high accounts")
			}
			if event.Level == "high" {
				prefix = "高风险待复核"
			}
			accounts[event.UserID] = true
		}
		title = fmt.Sprintf("[%s] %s · %d个账号", prefix, site, len(accounts))
		if len(accounts) == 1 {
			footerUserID = first.UserID
		}
		outcome = "检测命中，等待人工复核；不代表已封禁。"
		shown := map[int64]bool{}
		for _, event := range events {
			if shown[event.UserID] || len(shown) >= 10 {
				continue
			}
			shown[event.UserID] = true
			level := "中风险"
			if event.Level == "high" {
				level = "高风险"
			}
			reasons := []string{}
			for _, id := range event.FindingIDs {
				name, known := riskNotificationFindingNames[id]
				if known && len(reasons) < 2 {
					reasons = append(reasons, name)
				}
			}
			if len(reasons) == 0 {
				reasons = []string{"规则指标需复核"}
			}
			line := fmt.Sprintf("- 账号 **#%d** · %s · %s", event.UserID, level, strings.Join(reasons, " / "))
			if link := riskNotificationLink(config.ConsoleURL, "assessment", event.UserID); link != "" {
				line += " · [查看账号](" + link + ")"
			}
			lines = append(lines, line)
		}
		if len(accounts) > len(shown) {
			lines = append(lines, fmt.Sprintf("- 其余 %d 个账号请在后台查看", len(accounts)-len(shown)))
		}
	case "action":
		prefix := "处置未完成"
		action := "账号处置"
		if first.Action == "ban" {
			action = "封禁"
		} else if first.Action == "unban" {
			action = "解封"
		}
		switch first.State {
		case "verified":
			prefix, outcome = action+"已验证", "上游账号状态已读取验证，处置记录已保存。"
		case "uncertain", "conflict":
			prefix, outcome = "处置待核对", "上游状态或归属未确认，请查看记录；未声称处置成功。"
		case "failed":
			outcome = "本次处置未完成，原始记录保留，请人工复核。"
		default:
			return riskNotificationMessage{}, errors.New("unsupported action notification state")
		}
		title = fmt.Sprintf("[%s] %s · 账号#%d", prefix, site, first.UserID)
		account := fmt.Sprintf("- **账号**：#%d", first.UserID)
		if link := riskNotificationLink(config.ConsoleURL, "assessment", first.UserID); link != "" {
			account += " · [查看账号](" + link + ")"
		}
		lines = append(lines, account, "- **操作**："+action)
	case "scan_complete", "scan_failed":
		prefix := "扫描完成"
		outcome = "本批检测已结束，风险结论以账号评估为准。"
		if kind == "scan_failed" {
			prefix, outcome = "扫描需检查", "本批存在未完成或异常项，不能当作全部通过。"
		}
		title = fmt.Sprintf("[%s] %s · %d个账号", prefix, site, first.Scanned)
		lines = append(lines,
			fmt.Sprintf("- **账号**：已扫描 %d · 已评估 %d", first.Scanned, first.Assessed),
			fmt.Sprintf("- **结果**：已验证封禁 %d · 异常项 %d", first.Banned, first.Errors))
	case "system_fault", "system_recovered", "ip_fault", "ip_recovered":
		name := map[string]string{
			"ai_assessment": "AI 风险复核", "log_sync": "日志同步", "risk_scan": "风险扫描",
			"ip_maintenance": "IP 情报更新", "native_login_audit": "登录审计同步",
		}[first.FaultKey]
		if name == "" {
			name = "检测链路"
		}
		prefix, outcome := "检测异常", "当前检测链路未完成，已有记录保留；请检查后台状态。"
		if kind == "ip_fault" {
			prefix = "IP 情报异常"
		}
		if kind == "system_recovered" || kind == "ip_recovered" {
			prefix, outcome = "检测已恢复", "此前异常链路已完成一次成功运行。"
			if kind == "ip_recovered" {
				prefix = "IP 情报已恢复"
			}
		}
		title = fmt.Sprintf("[%s] %s · %s", prefix, site, name)
		lines = append(lines, "- **范围**："+name, "- **状态**："+outcome)
		outcome = ""
	case "test":
		title, outcome = "[通知测试] "+site, "这是一条手动测试消息，不代表发现风险或已执行处置。"
		lines = append(lines, "- **模块**：风险通知")
	default:
		return riskNotificationMessage{}, errors.New("unsupported notification kind")
	}
	body := []string{"### " + riskNotificationText(title, 180)}
	if outcome != "" {
		body = append(body, outcome)
	}
	body = append(body, strings.Join(lines, "\n"))
	if windowStart > 0 && windowEnd > windowStart {
		body = append(body, fmt.Sprintf("**检测窗口**：%s 至 %s · %s",
			riskNotificationTime(windowStart, location), riskNotificationTime(windowEnd-1, location),
			riskNotificationText(location.String(), 40)))
	}
	body = append(body, "**时间**："+riskNotificationTime(occurredAt, location)+" · "+riskNotificationText(location.String(), 40))
	if link := riskNotificationLink(config.ConsoleURL, kind, footerUserID); link != "" {
		body = append(body, "[打开风险后台]("+link+")")
	}
	body = append(body, "事件 "+riskNotificationEventReference(strings.Join(references, "\n")))
	return riskNotificationMessage{Title: title, Text: strings.Join(body, "\n\n")}, nil
}
