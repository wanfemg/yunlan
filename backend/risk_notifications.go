package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
)

const (
	riskNotificationConfigKey   = "notification:config"
	riskNotificationStateKey    = "notification:delivery"
	riskNotificationIndexKey    = "notification:index"
	riskNotificationPrefix      = "notification:outbox:"
	riskNotificationHistorySize = 500
	riskNotificationQueueSize   = 1000
	riskNotificationMaxAttempts = 5
)

type riskNotificationConfig struct {
	Enabled         bool     `json:"enabled"`
	SiteName        string   `json:"site_name"`
	ConsoleURL      string   `json:"console_url"`
	Webhook         string   `json:"webhook"`
	Secret          string   `json:"secret"`
	Keyword         string   `json:"keyword"`
	AtMobiles       []string `json:"at_mobiles"`
	RiskAlerts      bool     `json:"risk_alerts"`
	ActionResults   bool     `json:"action_results"`
	ScanSummaries   bool     `json:"scan_summaries"`
	SystemAlerts    bool     `json:"system_alerts"`
	IPAlerts        bool     `json:"ip_alerts"`
	MinimumLevel    string   `json:"minimum_level"`
	CooldownMinutes int      `json:"cooldown_minutes"`
	Revision        int64    `json:"revision"`
	ActivatedAt     int64    `json:"activated_at,omitempty"`
	Timezone        string   `json:"-"`
}

type riskNotificationRuntime struct {
	mu    sync.Mutex
	ready atomic.Bool
	send  func(context.Context, riskDingTalkDestination, riskNotificationMessage) riskDingTalkReceipt
}

type riskNotificationOutbox struct {
	ID              string                  `json:"id"`
	State           string                  `json:"state"`
	Kind            string                  `json:"kind"`
	Title           string                  `json:"title"`
	Text            string                  `json:"text"`
	CreatedAt       int64                   `json:"created_at"`
	UpdatedAt       int64                   `json:"updated_at"`
	Attempts        int                     `json:"attempts"`
	NextAttemptAt   int64                   `json:"next_attempt_at"`
	LastError       string                  `json:"last_error"`
	Revision        int64                   `json:"revision"`
	Fingerprint     string                  `json:"fingerprint"`
	Events          []riskNotificationEvent `json:"events"`
	LastAttemptAt   int64                   `json:"last_attempt_at"`
	UserGenerations map[string]int64        `json:"user_generations,omitempty"`
}

type riskNotificationDelivery struct {
	Fingerprint    string `json:"fingerprint"`
	LastSuccess    int64  `json:"last_success"`
	LastErrorAt    int64  `json:"last_error_at"`
	LastError      string `json:"last_error"`
	LastDispatchAt int64  `json:"last_dispatch_at"`
	LastTestAt     int64  `json:"last_test_at"`
}

type riskNotificationDedup struct {
	Active         bool   `json:"active"`
	Level          string `json:"level"`
	Signature      string `json:"signature"`
	EventID        string `json:"event_id"`
	WindowEnd      int64  `json:"window_end"`
	OccurredAt     int64  `json:"occurred_at"`
	LastEnqueuedAt int64  `json:"last_enqueued_at"`
	Revision       int64  `json:"revision"`
	Fingerprint    string `json:"fingerprint"`
	Generation     int64  `json:"generation"`
	NotifiedActive bool   `json:"notified_active"`
	OutboxID       string `json:"outbox_id"`
}

type riskNotificationIndex struct {
	IDs []string `json:"ids"`
}

func defaultRiskNotificationConfig() riskNotificationConfig {
	return riskNotificationConfig{
		SiteName: "云岚站长后台", AtMobiles: []string{}, RiskAlerts: true, ActionResults: true,
		SystemAlerts: true, MinimumLevel: "medium", CooldownMinutes: 60,
	}
}

func notificationDigest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func notificationFingerprint(config riskNotificationConfig) string {
	value, _ := json.Marshal([]any{config.Webhook, config.Secret, config.Keyword, config.AtMobiles})
	return notificationDigest(string(value))
}

func (config riskNotificationConfig) destination() riskDingTalkDestination {
	return riskDingTalkDestination{Webhook: config.Webhook, Secret: config.Secret, Keyword: config.Keyword, AtMobiles: config.AtMobiles}
}

func validateRiskNotificationConfig(config riskNotificationConfig) error {
	for _, field := range []struct {
		value string
		limit int
	}{{config.SiteName, 80}, {config.ConsoleURL, 2000}, {config.Keyword, 100}, {config.Webhook, 2048}, {config.Secret, 512}} {
		if !utf8.ValidString(field.value) || utf8.RuneCountInString(field.value) > field.limit || strings.ContainsAny(field.value, "\x00\r\n") {
			return riskFailure(http.StatusBadRequest, "通知配置内容无效或超过长度限制。")
		}
	}
	if config.SiteName == "" || config.CooldownMinutes < 1 || config.CooldownMinutes > 1440 ||
		config.MinimumLevel != "medium" && config.MinimumLevel != "high" {
		return riskFailure(http.StatusBadRequest, "站点名称、最低风险等级或冷却时间无效。")
	}
	if config.ConsoleURL != "" {
		address, err := url.Parse(config.ConsoleURL)
		if err != nil || address.Host == "" || address.User != nil || address.RawQuery != "" || address.Fragment != "" ||
			address.Scheme != "https" && address.Scheme != "http" {
			return riskFailure(http.StatusBadRequest, "后台地址须为不含凭据、查询参数和片段的 HTTP(S) 地址。")
		}
	}
	if config.Enabled && config.Webhook == "" {
		return riskFailure(http.StatusBadRequest, "开启通知前先填写钉钉机器人 Webhook。")
	}
	if config.Webhook != "" {
		if err := validateRiskDingTalkDestination(config.destination()); err != nil {
			return riskFailure(http.StatusBadRequest, "钉钉机器人地址、加签、关键词或手机号格式无效。")
		}
	}
	return nil
}

func (s *dashboardService) riskNotificationConfig(ctx context.Context) (riskNotificationConfig, error) {
	config := defaultRiskNotificationConfig()
	if _, err := s.riskModule().get(ctx, riskNotificationConfigKey, &config); err != nil {
		return config, err
	}
	config.Timezone = s.config.Timezone
	if config.Timezone == "" {
		config.Timezone = "UTC"
	}
	if err := validateRiskNotificationConfig(config); err != nil {
		return config, riskFailure(http.StatusServiceUnavailable, "已保存的通知配置无效。")
	}
	return config, nil
}

func publicRiskNotificationConfig(config riskNotificationConfig) gin.H {
	webhook, secret := config.Webhook != "", config.Secret != ""
	config.Webhook, config.Secret, config.ActivatedAt = "", "", 0
	return gin.H{"config": config, "webhook_configured": webhook, "secret_configured": secret, "revision": config.Revision}
}

func publicRiskNotificationOutbox(record riskNotificationOutbox) gin.H {
	return gin.H{
		"id": record.ID, "state": record.State, "kind": record.Kind, "title": record.Title, "text": record.Text,
		"created_at": record.CreatedAt, "updated_at": record.UpdatedAt, "attempts": record.Attempts,
		"next_attempt_at": record.NextAttemptAt, "last_error": record.LastError,
		"event_count": len(record.Events), "revision": record.Revision,
	}
}

func (s *dashboardService) withRiskNotificationQueue(ctx context.Context, action func() error) error {
	s.notifications.mu.Lock()
	defer s.notifications.mu.Unlock()
	store, owner := s.riskModule(), riskID("notify-lock")
	held, err := store.acquire(ctx, "notification-queue", owner, 60)
	if err != nil {
		return err
	}
	if !held {
		return riskFailure(http.StatusConflict, "通知队列正在处理，请稍后重试。")
	}
	defer store.release(context.Background(), "notification-queue", owner)
	return action()
}

func (s *dashboardService) riskNotificationRecords(ctx context.Context) ([]riskNotificationOutbox, error) {
	store := s.riskModule()
	var index riskNotificationIndex
	if _, err := store.get(ctx, riskNotificationIndexKey, &index); err != nil {
		return nil, err
	}
	if len(index.IDs) > riskNotificationQueueSize+riskNotificationHistorySize {
		return nil, riskFailure(http.StatusServiceUnavailable, "通知队列索引超过上限。")
	}
	payloads := make([]json.RawMessage, 0, len(index.IDs))
	wanted := make(map[string]bool, len(index.IDs))
	order := make(map[string]int, len(index.IDs))
	for position, id := range index.IDs {
		if len(id) > 96 || !strings.HasPrefix(id, "notification-") || wanted[id] {
			return nil, riskFailure(http.StatusServiceUnavailable, "通知队列索引无效。")
		}
		wanted[id] = true
		order[id] = position
	}
	if store.service.config.Mode == "demo" {
		store.mu.Lock()
		for _, id := range index.IDs {
			payloads = append(payloads, append(json.RawMessage(nil), store.docs[riskNotificationPrefix+id]...))
		}
		store.mu.Unlock()
	} else {
		for start := 0; start < len(index.IDs); start += 200 {
			batch := index.IDs[start:min(start+200, len(index.IDs))]
			args := make([]any, len(batch))
			for position, id := range batch {
				args[position] = riskNotificationPrefix + id
			}
			rows, err := s.management.query(ctx, "SELECT payload FROM siteadmin_risk_state WHERE state_key IN ("+
				strings.TrimSuffix(strings.Repeat("?,", len(batch)), ",")+")", args...)
			if err != nil {
				return nil, riskFailure(http.StatusServiceUnavailable, "通知记录暂时不可读。")
			}
			for rows.Next() {
				var payload []byte
				if err := rows.Scan(&payload); err != nil {
					_ = rows.Close()
					return nil, riskFailure(http.StatusServiceUnavailable, "通知记录暂时不可读。")
				}
				payloads = append(payloads, payload)
			}
			if err := errors.Join(rows.Err(), rows.Close()); err != nil {
				return nil, riskFailure(http.StatusServiceUnavailable, "通知记录暂时不可读。")
			}
		}
	}
	if len(payloads) != len(index.IDs) {
		return nil, riskFailure(http.StatusServiceUnavailable, "通知队列索引与记录不一致。")
	}
	records := make([]riskNotificationOutbox, 0, len(index.IDs))
	for _, payload := range payloads {
		var record riskNotificationOutbox
		if json.Unmarshal(payload, &record) != nil || !wanted[record.ID] {
			return nil, riskFailure(http.StatusServiceUnavailable, "通知历史暂时不可读。")
		}
		delete(wanted, record.ID)
		records = append(records, record)
	}
	sort.Slice(records, func(i, j int) bool {
		if records[i].CreatedAt != records[j].CreatedAt {
			return records[i].CreatedAt < records[j].CreatedAt
		}
		return order[records[i].ID] < order[records[j].ID]
	})
	return records, nil
}

func notificationTerminal(state string) bool {
	return state == "sent" || state == "failed" || state == "skipped" || state == "preview"
}

func (s *dashboardService) pruneRiskNotifications(ctx context.Context, records []riskNotificationOutbox) error {
	terminal := []string{}
	for _, record := range records {
		if notificationTerminal(record.State) {
			terminal = append(terminal, riskNotificationPrefix+record.ID)
		}
	}
	if len(terminal) <= riskNotificationHistorySize {
		return nil
	}
	remove := terminal[:len(terminal)-riskNotificationHistorySize]
	deleted := map[string]bool{}
	for _, key := range remove {
		deleted[key] = true
	}
	index := riskNotificationIndex{IDs: []string{}}
	for _, record := range records {
		if !deleted[riskNotificationPrefix+record.ID] {
			index.IDs = append(index.IDs, record.ID)
		}
	}
	body, err := json.Marshal(index)
	if err != nil {
		return riskFailure(http.StatusInternalServerError, "通知索引编码失败。")
	}
	store := s.riskModule()
	if store.service.config.Mode == "demo" {
		store.mu.Lock()
		defer store.mu.Unlock()
		for _, key := range remove {
			delete(store.docs, key)
			delete(store.updated, key)
		}
		store.docs[riskNotificationIndexKey] = body
		store.updated[riskNotificationIndexKey] = store.now().Unix()
		return nil
	}
	if s.management.db == nil {
		return riskFailure(http.StatusServiceUnavailable, "通知历史整理数据库不可用。")
	}
	tx, err := s.management.db.BeginTx(ctx, nil)
	if err != nil {
		return riskFailure(http.StatusServiceUnavailable, "通知历史整理失败。")
	}
	defer tx.Rollback()
	for _, key := range remove {
		if _, err := tx.ExecContext(ctx, bindQuery(s.management.driver,
			"DELETE FROM siteadmin_risk_state WHERE state_key=?"), key); err != nil {
			return riskFailure(http.StatusServiceUnavailable, "通知历史整理失败。")
		}
	}
	if _, err := tx.ExecContext(ctx, bindQuery(s.management.driver,
		"UPDATE siteadmin_risk_state SET payload=?,updated_at=? WHERE state_key=?"),
		string(body), store.now().Unix(), riskNotificationIndexKey); err != nil {
		return riskFailure(http.StatusServiceUnavailable, "通知历史索引更新失败。")
	}
	if err := tx.Commit(); err != nil {
		return riskFailure(http.StatusServiceUnavailable, "通知历史整理提交失败。")
	}
	return nil
}

func riskNotificationAllowed(config riskNotificationConfig, event riskNotificationEvent) bool {
	switch event.Kind {
	case "assessment":
		return config.RiskAlerts && (event.Level == "high" || event.Level == "medium" && config.MinimumLevel == "medium")
	case "action":
		return config.ActionResults
	case "scan_complete":
		return config.ScanSummaries
	case "scan_failed", "system_fault", "system_recovered":
		return config.SystemAlerts
	case "ip_fault", "ip_recovered":
		return config.IPAlerts
	case "test":
		return true
	}
	return false
}

func (s *dashboardService) enqueueRiskNotification(ctx context.Context, event riskNotificationEvent) error {
	return s.withRiskNotificationQueue(ctx, func() error {
		return s.enqueueRiskNotificationLocked(ctx, event, false)
	})
}

func (s *dashboardService) enqueueRiskNotificationLocked(ctx context.Context, event riskNotificationEvent, explicit bool) error {
	config, err := s.riskNotificationConfig(ctx)
	if err != nil {
		return err
	}
	if !explicit && !config.Enabled {
		return nil
	}
	if event.ID == "" || len(event.ID) > 200 || event.UserID < 0 || len(event.FindingIDs) > 40 ||
		len(event.FaultKey) > 128 || event.OccurredAt <= 0 || len(event.Summary) > 1000 {
		return riskFailure(http.StatusBadRequest, "通知事件内容无效。")
	}
	now := s.riskModule().now().Unix()
	if !explicit && event.OccurredAt < config.ActivatedAt {
		return nil
	}
	store := s.riskModule()
	scope := event.Kind + ":" + event.ID
	if event.Kind == "assessment" {
		scope = "user:" + strconv.FormatInt(event.UserID, 10)
	} else if event.FaultKey != "" {
		scope = "fault:" + event.FaultKey
	}
	key := "notification:dedup:" + notificationDigest(scope)
	var previous riskNotificationDedup
	if _, err := store.get(ctx, key, &previous); err != nil {
		return err
	}
	if event.Kind == "assessment" && (event.WindowEnd < previous.WindowEnd ||
		event.WindowEnd == previous.WindowEnd && event.OccurredAt < previous.OccurredAt) {
		return nil
	}
	if event.FaultKey != "" && event.OccurredAt < previous.OccurredAt {
		return nil
	}
	if event.Kind == "assessment" && (event.Level != "medium" && event.Level != "high" ||
		config.MinimumLevel == "high" && event.Level == "medium") {
		wasActive := previous.Active
		previous.Active, previous.WindowEnd, previous.OccurredAt = false, event.WindowEnd, event.OccurredAt
		previous.EventID = event.ID
		if !wasActive {
			return store.put(ctx, key, previous)
		}
		records := map[string]any{key: previous}
		items, err := s.riskNotificationRecords(ctx)
		if err != nil {
			return err
		}
		for _, record := range items {
			if record.Kind != "assessment" || record.State != "pending" {
				continue
			}
			remaining := []riskNotificationEvent{}
			for _, item := range record.Events {
				if item.UserID != event.UserID {
					remaining = append(remaining, item)
				}
			}
			if len(remaining) == len(record.Events) {
				continue
			}
			record.Events, record.UpdatedAt = remaining, now
			if len(remaining) == 0 {
				record.State, record.NextAttemptAt = "skipped", 0
				record.LastError = "最新评估已解除风险，未发送旧提醒。"
			} else {
				message, err := renderRiskNotification(config, remaining)
				if err != nil {
					return riskFailure(http.StatusInternalServerError, "通知摘要更新失败。")
				}
				record.Title, record.Text = message.Title, message.Text
			}
			records[riskNotificationPrefix+record.ID] = record
		}
		return store.putMany(ctx, records)
	}
	if !explicit && (!config.Enabled || !riskNotificationAllowed(config, event)) {
		return nil
	}
	if previous.Revision != config.Revision || previous.Fingerprint != notificationFingerprint(config) {
		previous.Active, previous.LastEnqueuedAt = false, 0
	}
	if event.Kind == "system_recovered" || event.Kind == "ip_recovered" {
		if !previous.Active {
			return nil
		}
		if !previous.NotifiedActive {
			previous.Active, previous.OccurredAt, previous.EventID = false, event.OccurredAt, event.ID
			return store.put(ctx, key, previous)
		}
	} else if event.ID == previous.EventID {
		return nil
	}
	findings := append([]string(nil), event.FindingIDs...)
	sort.Strings(findings)
	signature := notificationDigest(event.Kind + ":" + event.Level + ":" + strings.Join(findings, ",") + ":" + event.State)
	escalated := event.Kind == "assessment" && previous.Level != "high" && event.Level == "high"
	if event.FaultKey != "" && !event.Recovered && !previous.NotifiedActive && previous.LastEnqueuedAt > 0 &&
		now-previous.LastEnqueuedAt < int64(config.CooldownMinutes)*60 {
		previous.Active, previous.OccurredAt, previous.EventID = true, event.OccurredAt, event.ID
		return store.put(ctx, key, previous)
	}
	if previous.Active && (event.FaultKey == "" || previous.NotifiedActive) && !event.Recovered && !escalated && (previous.Signature == signature ||
		now-previous.LastEnqueuedAt < int64(config.CooldownMinutes)*60) {
		previous.EventID, previous.WindowEnd, previous.OccurredAt = event.ID, event.WindowEnd, event.OccurredAt
		previous.Level = event.Level
		records := map[string]any{key: previous}
		if event.Kind == "assessment" && previous.OutboxID != "" {
			var pending riskNotificationOutbox
			found, err := store.get(ctx, riskNotificationPrefix+previous.OutboxID, &pending)
			if err != nil {
				return err
			}
			if found && pending.State == "pending" {
				for index := range pending.Events {
					if pending.Events[index].UserID == event.UserID {
						pending.Events[index] = event
					}
				}
				message, err := renderRiskNotification(config, pending.Events)
				if err != nil {
					return riskFailure(http.StatusInternalServerError, "通知摘要更新失败。")
				}
				pending.Title, pending.Text, pending.UpdatedAt = message.Title, message.Text, now
				records[riskNotificationPrefix+pending.ID] = pending
			}
		}
		return store.putMany(ctx, records)
	}
	records, err := s.riskNotificationRecords(ctx)
	if err != nil {
		return err
	}
	if err := s.pruneRiskNotifications(ctx, records); err != nil {
		return err
	}
	records, err = s.riskNotificationRecords(ctx)
	if err != nil {
		return err
	}
	pending := 0
	for _, record := range records {
		if !notificationTerminal(record.State) {
			pending++
		}
	}
	if pending >= riskNotificationQueueSize {
		return riskFailure(http.StatusServiceUnavailable, "通知积压达到上限，检测结果已保留在后台。")
	}
	record := riskNotificationOutbox{ID: riskID("notification"), Kind: event.Kind, State: "pending",
		CreatedAt: now, UpdatedAt: now, NextAttemptAt: now, Revision: config.Revision,
		Fingerprint: notificationFingerprint(config), Events: []riskNotificationEvent{event}, UserGenerations: map[string]int64{}}
	generation := previous.Generation
	if event.Kind == "assessment" {
		generation++
	}
	if event.Kind == "assessment" && !explicit {
		record.NextAttemptAt += 45
		for _, candidate := range records {
			if candidate.Kind == "assessment" && candidate.State == "pending" && candidate.Attempts == 0 &&
				candidate.Revision == config.Revision && candidate.NextAttemptAt > now && len(candidate.Events) < 10 {
				record = candidate
				if record.UserGenerations == nil {
					record.UserGenerations = map[string]int64{}
				}
				replaced := false
				for index := range record.Events {
					if record.Events[index].UserID == event.UserID {
						record.Events[index], replaced = event, true
						break
					}
				}
				if !replaced {
					record.Events = append(record.Events, event)
				}
				record.UpdatedAt = now
				break
			}
		}
	}
	if s.config.Mode == "demo" {
		record.State, record.NextAttemptAt = "preview", 0
	}
	message, err := renderRiskNotification(config, record.Events)
	if err != nil {
		return riskFailure(http.StatusBadRequest, "通知事件不支持生成消息。")
	}
	record.Title, record.Text = message.Title, message.Text
	if event.Kind == "assessment" {
		record.UserGenerations[strconv.FormatInt(event.UserID, 10)] = generation
	}
	next := riskNotificationDedup{Active: !event.Recovered, Level: event.Level, Signature: signature,
		EventID: event.ID, WindowEnd: event.WindowEnd, OccurredAt: event.OccurredAt, LastEnqueuedAt: now,
		Revision: config.Revision, Fingerprint: notificationFingerprint(config)}
	next.Generation, next.NotifiedActive = generation, !event.Recovered
	next.OutboxID = record.ID
	index := riskNotificationIndex{IDs: make([]string, 0, len(records)+1)}
	found := false
	for _, current := range records {
		index.IDs = append(index.IDs, current.ID)
		found = found || current.ID == record.ID
	}
	if !found {
		index.IDs = append(index.IDs, record.ID)
	}
	return store.putMany(ctx, map[string]any{
		riskNotificationPrefix + record.ID: record, key: next, riskNotificationIndexKey: index,
	})
}

func (s *dashboardService) processRiskNotification(ctx context.Context) error {
	store, owner := s.riskModule(), riskID("notify-worker")
	held, err := store.acquire(ctx, "notification-worker", owner, 60)
	if err != nil || !held {
		return err
	}
	defer store.release(context.Background(), "notification-worker", owner)
	var selected *riskNotificationOutbox
	var config riskNotificationConfig
	var delivery riskNotificationDelivery
	err = s.withRiskNotificationQueue(ctx, func() error {
		var err error
		config, err = s.riskNotificationConfig(ctx)
		if err != nil {
			return err
		}
		records, err := s.riskNotificationRecords(ctx)
		if err != nil {
			return err
		}
		if err := s.pruneRiskNotifications(ctx, records); err != nil {
			return err
		}
		if _, err := store.get(ctx, riskNotificationStateKey, &delivery); err != nil {
			return err
		}
		now := store.now().Unix()
		eligible := make([]riskNotificationOutbox, 0, len(records))
		for _, record := range records {
			if !notificationTerminal(record.State) && (record.Revision != config.Revision ||
				record.Fingerprint != notificationFingerprint(config) || !config.Enabled && record.Kind != "test" || s.config.Mode == "demo") {
				record.State, record.UpdatedAt, record.NextAttemptAt = "skipped", now, 0
				record.LastError = "配置已变化、通知已关闭或当前为演示模式，未发送旧消息。"
				if err := store.put(ctx, riskNotificationPrefix+record.ID, record); err != nil {
					return err
				}
				continue
			}
			eligible = append(eligible, record)
		}
		records = eligible
		sort.SliceStable(records, func(i, j int) bool {
			urgent := func(kind string) bool { return kind != "assessment" && kind != "scan_complete" }
			if urgent(records[i].Kind) != urgent(records[j].Kind) {
				return urgent(records[i].Kind)
			}
			return records[i].CreatedAt < records[j].CreatedAt
		})
		faultStates := map[string]string{}
		blockedRecoveries := map[string]string{}
		for _, record := range records {
			if record.Revision != config.Revision || record.Fingerprint != notificationFingerprint(config) {
				continue
			}
			for _, event := range record.Events {
				if event.FaultKey == "" {
					continue
				}
				if event.Recovered {
					if state := faultStates[event.FaultKey]; state != "sent" {
						if state == "" {
							// Pruned history cannot prove a confirmed fault receipt.
							state = "unknown"
						}
						blockedRecoveries[record.ID] = state
					}
				} else {
					faultStates[event.FaultKey] = record.State
				}
			}
		}
		if now-delivery.LastDispatchAt < 6 {
			return nil
		}
		for _, record := range records {
			if notificationTerminal(record.State) {
				continue
			}
			if record.Revision != config.Revision || record.Fingerprint != notificationFingerprint(config) ||
				!config.Enabled && record.Kind != "test" || s.config.Mode == "demo" {
				record.State, record.UpdatedAt, record.NextAttemptAt = "skipped", now, 0
				record.LastError = "配置已变化、通知已关闭或当前为演示模式，未发送旧消息。"
				if err := store.put(ctx, riskNotificationPrefix+record.ID, record); err != nil {
					return err
				}
				continue
			}
			if record.CreatedAt < now-7*86400 || record.Attempts >= riskNotificationMaxAttempts {
				record.State, record.UpdatedAt, record.NextAttemptAt = "failed", now, 0
				record.LastError = "通知已过期或重试次数已耗尽，未继续发送。"
				if err := store.put(ctx, riskNotificationPrefix+record.ID, record); err != nil {
					return err
				}
				continue
			}
			if record.State == "attempt" && now-record.LastAttemptAt < 60 || record.NextAttemptAt > now {
				continue
			}
			if state := blockedRecoveries[record.ID]; state != "" {
				if state == "unknown" || notificationTerminal(state) {
					record.State, record.UpdatedAt, record.NextAttemptAt = "skipped", now, 0
					record.LastError = "无法核实原异常提醒的成功回执，未发送恢复提醒。"
					if err := store.put(ctx, riskNotificationPrefix+record.ID, record); err != nil {
						return err
					}
				}
				continue
			}
			updates := map[string]any{}
			if record.Kind == "assessment" {
				policy, err := store.config(ctx)
				if err != nil {
					return err
				}
				events := make([]riskNotificationEvent, 0, len(record.Events))
				for _, event := range record.Events {
					withdrawn := event.WindowStart < s.logReadStart()
					if !withdrawn && strings.HasPrefix(event.ID, "assessment:") {
						var assessment riskAssessment
						found, err := store.get(ctx, event.ID, &assessment)
						if err != nil {
							return err
						}
						if found && (assessment.RuleVersion != policy.Version || assessment.DetectionRevision != riskDetectionRevision) {
							withdrawn = true
						}
					}
					key := "notification:dedup:" + notificationDigest("user:"+strconv.FormatInt(event.UserID, 10))
					var current riskNotificationDedup
					_, err := store.get(ctx, key, &current)
					if err != nil {
						return err
					}
					matches := current.Active && current.Revision == record.Revision && current.Fingerprint == record.Fingerprint &&
						current.Generation == record.UserGenerations[strconv.FormatInt(event.UserID, 10)]
					if withdrawn {
						if matches && current.OutboxID == record.ID {
							current.Active = false
							updates[key] = current
						}
						continue
					}
					if matches {
						events = append(events, event)
					}
				}
				record.Events = events
				if len(events) == 0 {
					record.State, record.UpdatedAt, record.NextAttemptAt = "skipped", now, 0
					record.LastError = "最新评估、复核或检测配置已变化，未发送旧提醒。"
					updates[riskNotificationPrefix+record.ID] = record
					if err := store.putMany(ctx, updates); err != nil {
						return err
					}
					continue
				}
				message, err := renderRiskNotification(config, events)
				if err != nil {
					return riskFailure(http.StatusServiceUnavailable, "通知摘要暂时不可生成。")
				}
				record.Title, record.Text = message.Title, message.Text
			}
			record.State, record.LastAttemptAt, record.UpdatedAt = "attempt", now, now
			record.Attempts++
			delivery.LastDispatchAt = now
			updates[riskNotificationPrefix+record.ID], updates[riskNotificationStateKey] = record, delivery
			if err := store.putMany(ctx, updates); err != nil {
				return err
			}
			selected = &record
			return nil
		}
		return nil
	})
	if err != nil || selected == nil {
		return err
	}
	message := riskNotificationMessage{Title: selected.Title, Text: selected.Text}
	var receipt riskDingTalkReceipt
	if s.notifications.send != nil {
		receipt = s.notifications.send(ctx, config.destination(), message)
	} else {
		receipt = sendRiskDingTalk(ctx, config.destination(), message, nil, store.now())
	}
	return s.withRiskNotificationQueue(ctx, func() error {
		now := store.now().Unix()
		if _, err := store.get(ctx, riskNotificationStateKey, &delivery); err != nil {
			return err
		}
		selected.UpdatedAt, selected.NextAttemptAt = now, 0
		if receipt.Confirmed {
			selected.State, selected.LastError = "sent", ""
			delivery.Fingerprint, delivery.LastSuccess, delivery.LastError = selected.Fingerprint, now, ""
		} else {
			selected.State, selected.LastError = "failed", "钉钉未确认投递，请检查机器人配置或网络。"
			if receipt.Message != "" {
				selected.LastError = string([]rune(receipt.Message)[:min(len([]rune(receipt.Message)), 200)])
			}
			delivery.Fingerprint, delivery.LastErrorAt, delivery.LastError = selected.Fingerprint, now, selected.LastError
			if receipt.Retryable && selected.Attempts < riskNotificationMaxAttempts {
				selected.State = "pending"
				selected.NextAttemptAt = now + int64(30*(1<<min(selected.Attempts-1, 6)))
			}
		}
		return store.putMany(ctx, map[string]any{
			riskNotificationPrefix + selected.ID: *selected, riskNotificationStateKey: delivery,
		})
	})
}

func (s *dashboardService) runRiskNotificationScheduler(ctx context.Context) {
	s.notifications.ready.Store(true)
	defer s.notifications.ready.Store(false)
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		_ = s.reconcileRiskNotifications(ctx)
		_ = s.processRiskNotification(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func registerRiskNotificationRoutes(router *gin.Engine, s *dashboardService, token string) {
	group := router.Group("/api/risk/notifications", requireAdminToken(token))
	group.GET("/config", s.riskNotificationConfigHTTP)
	group.PUT("/config", s.saveRiskNotificationConfigHTTP)
	group.GET("/status", s.riskNotificationStatusHTTP)
	group.GET("/history", s.riskNotificationHistoryHTTP)
	group.POST("/test", s.riskNotificationTestHTTP)
	group.POST("/retry", s.riskNotificationRetryHTTP)
}

func (s *dashboardService) riskNotificationConfigHTTP(c *gin.Context) {
	config, err := s.riskNotificationConfig(c.Request.Context())
	if err != nil {
		riskHTTPError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "data": publicRiskNotificationConfig(config)})
}

func (s *dashboardService) saveRiskNotificationConfigHTTP(c *gin.Context) {
	var draft struct {
		riskNotificationConfig
		ClearWebhook bool `json:"clear_webhook"`
		ClearSecret  bool `json:"clear_secret"`
	}
	if err := decodeRiskJSON(c, &draft); err != nil {
		riskHTTPError(c, err)
		return
	}
	var saved riskNotificationConfig
	err := s.withRiskNotificationQueue(c.Request.Context(), func() error {
		old, err := s.riskNotificationConfig(c.Request.Context())
		if err != nil {
			return err
		}
		saved = draft.riskNotificationConfig
		saved.SiteName, saved.ConsoleURL = strings.TrimSpace(saved.SiteName), strings.TrimRight(strings.TrimSpace(saved.ConsoleURL), "/")
		saved.Webhook, saved.Secret = strings.TrimSpace(saved.Webhook), strings.TrimSpace(saved.Secret)
		saved.Keyword, saved.Timezone = strings.TrimSpace(saved.Keyword), old.Timezone
		if saved.Webhook == "" && !draft.ClearWebhook {
			saved.Webhook = old.Webhook
		}
		if saved.Secret == "" && !draft.ClearSecret {
			saved.Secret = old.Secret
		}
		if draft.ClearWebhook {
			saved.Webhook = ""
		}
		if draft.ClearSecret {
			saved.Secret = ""
		}
		if saved.AtMobiles == nil {
			saved.AtMobiles = []string{}
		}
		saved.Revision = old.Revision
		saved.ActivatedAt = old.ActivatedAt
		if err := validateRiskNotificationConfig(saved); err != nil {
			return err
		}
		if !reflect.DeepEqual(saved, old) {
			saved.Revision++
			if saved.Enabled {
				saved.ActivatedAt = s.riskModule().now().Unix()
			}
		}
		return s.riskModule().put(c.Request.Context(), riskNotificationConfigKey, saved)
	})
	if err != nil {
		riskHTTPError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "data": publicRiskNotificationConfig(saved)})
}

func (s *dashboardService) riskNotificationStatusHTTP(c *gin.Context) {
	config, err := s.riskNotificationConfig(c.Request.Context())
	if err != nil {
		riskHTTPError(c, err)
		return
	}
	var delivery riskNotificationDelivery
	if _, err = s.riskModule().get(c.Request.Context(), riskNotificationStateKey, &delivery); err != nil {
		riskHTTPError(c, err)
		return
	}
	records, err := s.riskNotificationRecords(c.Request.Context())
	if err != nil {
		riskHTTPError(c, err)
		return
	}
	pending, failed, sent := 0, 0, 0
	for _, record := range records {
		if record.Revision != config.Revision || record.Fingerprint != notificationFingerprint(config) {
			continue
		}
		if record.State == "sent" {
			sent++
		} else if record.State == "failed" {
			failed++
		} else if !notificationTerminal(record.State) {
			pending++
		}
	}
	same := delivery.Fingerprint == notificationFingerprint(config)
	if !same {
		delivery.LastSuccess, delivery.LastErrorAt, delivery.LastError = 0, 0, ""
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "data": gin.H{
		"enabled": config.Enabled, "configured": config.Webhook != "", "mode": s.config.Mode,
		"external_delivery": s.config.Mode == "live", "worker_ready": s.notifications.ready.Load(),
		"delivery_verified": s.config.Mode == "live" && same && delivery.LastSuccess > 0 && delivery.LastSuccess >= delivery.LastErrorAt && delivery.LastError == "",
		"last_success":      delivery.LastSuccess, "last_error_at": delivery.LastErrorAt, "last_error": delivery.LastError,
		"pending": pending, "failed": failed, "sent": sent, "revision": config.Revision,
	}})
}

func (s *dashboardService) riskNotificationHistoryHTTP(c *gin.Context) {
	limit, err := positiveLogInt(c.Query("limit"), 20, 100)
	offset := 0
	if value := c.Query("offset"); value != "" {
		offset, _ = strconv.Atoi(value)
		if strconv.Itoa(offset) != value || offset < 0 || offset > 1000000 {
			err = errors.New("invalid offset")
		}
	}
	if err != nil {
		riskHTTPError(c, riskFailure(http.StatusBadRequest, "通知历史分页参数无效。"))
		return
	}
	records, err := s.riskNotificationRecords(c.Request.Context())
	if err != nil {
		riskHTTPError(c, err)
		return
	}
	for first, last := 0, len(records)-1; first < last; first, last = first+1, last-1 {
		records[first], records[last] = records[last], records[first]
	}
	items := []gin.H{}
	for _, record := range records[min(offset, len(records)):min(offset+limit, len(records))] {
		items = append(items, publicRiskNotificationOutbox(record))
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "data": gin.H{"items": items, "total": len(records), "limit": limit, "offset": offset}})
}

func (s *dashboardService) riskNotificationTestHTTP(c *gin.Context) {
	var response gin.H
	err := s.withRiskNotificationQueue(c.Request.Context(), func() error {
		config, err := s.riskNotificationConfig(c.Request.Context())
		if err != nil {
			return err
		}
		now := s.riskModule().now().Unix()
		var delivery riskNotificationDelivery
		if _, err := s.riskModule().get(c.Request.Context(), riskNotificationStateKey, &delivery); err != nil {
			return err
		}
		if now-delivery.LastTestAt < 30 {
			return riskFailure(http.StatusTooManyRequests, "测试通知过于频繁，请稍后重试。")
		}
		event := riskNotificationEvent{ID: riskID("notification-test"), Kind: "test", OccurredAt: now}
		message, err := renderRiskNotification(config, []riskNotificationEvent{event})
		if err != nil {
			return riskFailure(http.StatusInternalServerError, "测试消息生成失败。")
		}
		if s.config.Mode != "demo" && config.Webhook == "" {
			return riskFailure(http.StatusBadRequest, "先保存钉钉机器人 Webhook，再发送测试。")
		}
		if err := s.enqueueRiskNotificationLocked(c.Request.Context(), event, true); err != nil {
			return err
		}
		delivery.LastTestAt = now
		if err := s.riskModule().put(c.Request.Context(), riskNotificationStateKey, delivery); err != nil {
			return err
		}
		response = gin.H{"preview": s.config.Mode == "demo", "queued": s.config.Mode != "demo", "title": message.Title, "text": message.Text}
		return nil
	})
	if err != nil {
		riskHTTPError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "data": response})
}

func (s *dashboardService) riskNotificationRetryHTTP(c *gin.Context) {
	var input struct {
		ID string `json:"id"`
	}
	if err := decodeRiskJSON(c, &input); err != nil || len(input.ID) > 96 || !strings.HasPrefix(input.ID, "notification-") {
		riskHTTPError(c, riskFailure(http.StatusBadRequest, "通知记录标识无效。"))
		return
	}
	var record riskNotificationOutbox
	err := s.withRiskNotificationQueue(c.Request.Context(), func() error {
		config, err := s.riskNotificationConfig(c.Request.Context())
		if err != nil {
			return err
		}
		found, err := s.riskModule().get(c.Request.Context(), riskNotificationPrefix+input.ID, &record)
		if err != nil {
			return err
		}
		if !found || record.State != "failed" {
			return riskFailure(http.StatusConflict, "仅失败的通知支持重新排队。")
		}
		if s.config.Mode != "live" || record.Revision != config.Revision || record.Fingerprint != notificationFingerprint(config) ||
			!config.Enabled && record.Kind != "test" {
			return riskFailure(http.StatusConflict, "当前模式或通知配置已变化，旧消息不会转投新机器人。")
		}
		record.State, record.LastError, record.Attempts = "pending", "", 0
		record.NextAttemptAt, record.UpdatedAt = s.riskModule().now().Unix(), s.riskModule().now().Unix()
		return s.riskModule().put(c.Request.Context(), riskNotificationPrefix+record.ID, record)
	})
	if err != nil {
		riskHTTPError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "data": publicRiskNotificationOutbox(record)})
}
