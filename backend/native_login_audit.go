package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"
)

const nativeLoginBatchSize = 1000
const nativeLoginBatchLimit = 100

type nativeLoginAuditSource struct {
	Table     string          `json:"table"`
	State     string          `json:"state"`
	Cursor    int64           `json:"cursor"`
	Watermark int64           `json:"watermark"`
	Columns   map[string]bool `json:"-"`
}

type nativeLoginAuditStatus struct {
	State              string                   `json:"state"`
	CheckedAt          int64                    `json:"checked_at"`
	LastSync           int64                    `json:"last_sync"`
	Imported           int64                    `json:"imported"`
	Complete           bool                     `json:"complete"`
	UserAgentAvailable bool                     `json:"user_agent_available"`
	LoginFailures      bool                     `json:"login_failures"`
	BrowserID          bool                     `json:"browser_id"`
	Sources            []nativeLoginAuditSource `json:"sources"`
	Message            string                   `json:"message"`
}

type nativeLoginAuditRuntime struct {
	mu     sync.Mutex
	status nativeLoginAuditStatus
}

func missingNativeAuditTable(err error) bool {
	var postgres *pgconn.PgError
	var mySQL *mysql.MySQLError
	return errors.As(err, &postgres) && postgres.Code == "42P01" ||
		errors.As(err, &mySQL) && mySQL.Number == 1146
}

func (n *networkStore) nativeLoginAuditStatus() nativeLoginAuditStatus {
	n.loginAudit.mu.Lock()
	defer n.loginAudit.mu.Unlock()
	value := n.loginAudit.status
	value.Sources = append([]nativeLoginAuditSource(nil), value.Sources...)
	for index := range value.Sources {
		value.Sources[index].Columns = maps.Clone(value.Sources[index].Columns)
	}
	if value.State == "" {
		value.State, value.Message = "not_checked", "原生登录审计尚未同步。"
	}
	return value
}

func (n *networkStore) saveNativeLoginAuditStatus(status nativeLoginAuditStatus) {
	status.Sources = append([]nativeLoginAuditSource(nil), status.Sources...)
	for index := range status.Sources {
		status.Sources[index].Columns = maps.Clone(status.Sources[index].Columns)
	}
	n.loginAudit.mu.Lock()
	n.loginAudit.status = status
	n.loginAudit.mu.Unlock()
	n.revision.Add(1)
}

func (n *networkStore) nativeLoginAuditCapabilities(ctx context.Context, force bool) (status nativeLoginAuditStatus, resultErr error) {
	status = n.nativeLoginAuditStatus()
	if !force && status.State != "error" && status.CheckedAt > 0 && n.clock().Unix()-status.CheckedAt < 600 {
		return status, nil
	}
	previous := status
	defer func() {
		if resultErr != nil {
			status.State, status.Complete, status.Message = "error", false, "原生登录审计读取失败；已提交事件保留，未推进失败批次游标。"
			n.saveNativeLoginAuditStatus(status)
		}
	}()
	status = nativeLoginAuditStatus{
		State: "unavailable", CheckedAt: n.clock().Unix(), Sources: []nativeLoginAuditSource{},
		Message:  "当前日志库未提供受支持的原生登录审计结构。",
		LastSync: previous.LastSync, Imported: previous.Imported, Complete: previous.Complete,
	}
	if n.service.config.Mode == "demo" {
		status.State, status.Message, status.Complete = "demo", "演示模式使用样本，不读取真实审计。", true
		n.saveNativeLoginAuditStatus(status)
		return status, nil
	}
	if n.service.logs.db == nil {
		status.State, status.Message = "unconfigured", "尚未配置 NewAPI 日志数据库。"
		n.saveNativeLoginAuditStatus(status)
		return status, nil
	}
	for _, table := range []string{"audit_logs", "logs"} {
		source := nativeLoginAuditSource{Table: table, State: "missing_table", Columns: map[string]bool{}}
		rows, err := n.service.logs.query(ctx, "SELECT * FROM "+table+" WHERE 1=0")
		if err != nil {
			if !missingNativeAuditTable(err) {
				status.State, status.Message = "error", "原生登录审计结构读取失败；未推进同步游标。"
				n.saveNativeLoginAuditStatus(status)
				return status, fmt.Errorf("read native login audit schema: %w", err)
			}
			status.Sources = append(status.Sources, source)
			continue
		}
		columns, readErr := rows.Columns()
		if err := errors.Join(readErr, rows.Close()); err != nil {
			return status, err
		}
		for _, column := range columns {
			source.Columns[strings.ToLower(column)] = true
		}
		required := []string{"id", "created_at", "user_id", "ip"}
		if table == "audit_logs" {
			required = append(required, "category", "action", "success")
		} else {
			required = append(required, "type")
		}
		source.State = "available"
		for _, column := range required {
			if !source.Columns[column] {
				source.State = "unsupported_schema"
			}
		}
		if source.State == "available" {
			status.State, status.Message = "available", "只读同步 NewAPI 成功登录审计，历史观测保留。"
			status.UserAgentAvailable = status.UserAgentAvailable || source.Columns["user_agent"] || source.Columns["other"]
		}
		for _, old := range previous.Sources {
			if old.Table == table {
				source.Cursor, source.Watermark = old.Cursor, old.Watermark
			}
		}
		status.Sources = append(status.Sources, source)
	}
	n.saveNativeLoginAuditStatus(status)
	return status, nil
}

func nativeAuditOptional(driver string, columns map[string]bool, name string) string {
	if columns[name] {
		if name == "other" {
			cast := "TEXT"
			if driver == "mysql" {
				cast = "CHAR"
			}
			return "COALESCE(CAST(other AS " + cast + "),'')"
		}
		return "COALESCE(" + name + ",'')"
	}
	return "''"
}

type nativeLoginAuditRow struct {
	id, at, user     int64
	ip, agent, other string
	event, request   string
}

func nativeLoginEvent(row nativeLoginAuditRow, table string) (networkEvent, error) {
	if row.id <= 0 || row.at <= 0 || row.user <= 0 {
		return networkEvent{}, errors.New("native successful login lacks verified identity or time")
	}
	var other struct {
		LoginMethod string `json:"login_method"`
		UserAgent   string `json:"user_agent"`
	}
	if row.other != "" {
		if err := json.Unmarshal([]byte(row.other), &other); err != nil {
			return networkEvent{}, errors.New("native login audit metadata is invalid")
		}
	}
	agent := row.agent
	if agent == "" {
		agent = other.UserAgent
	}
	if !utf8.ValidString(agent) || !utf8.ValidString(other.LoginMethod) {
		return networkEvent{}, errors.New("native login audit display metadata is not valid UTF-8")
	}
	truncated := false
	if len(agent) > 1024 {
		agent = agent[:1024]
		for !utf8.ValidString(agent) {
			agent = agent[:len(agent)-1]
		}
		truncated = true
	}
	// UA describes a client; it is never promoted to a stable browser identity.
	event := networkEvent{
		ID:     "newapi-" + table + ":" + strconv.FormatInt(row.id, 10),
		Source: networkSourceLogin, OccurredAt: row.at, UserID: row.user,
		IP: row.ip, Result: "success", Method: other.LoginMethod, UserAgent: agent,
		Metadata: map[string]string{
			"ip_source": "newapi_native_login_audit", "source_table": table,
			"native_event_id": row.event, "request_id": row.request,
		},
	}
	if truncated {
		event.Metadata["user_agent_truncated"] = "true"
	}
	return normalizeNetworkEvent(event)
}

func (n *networkStore) syncNativeLoginAudit(ctx context.Context, force bool) (status nativeLoginAuditStatus, resultErr error) {
	var err error
	status, err = n.nativeLoginAuditCapabilities(ctx, force)
	defer func() {
		if resultErr != nil {
			status.State, status.Complete, status.Message = "error", false, "原生登录审计同步失败；已提交事件保留，未推进失败批次游标。"
			n.saveNativeLoginAuditStatus(status)
		}
	}()
	if err != nil || status.State != "available" {
		return status, err
	}
	if err := n.ensure(ctx); err != nil {
		return status, err
	}
	status.Imported, status.Complete = 0, true
	retention, err := n.getMeta(ctx, "retention_cutoff")
	if err != nil {
		return status, err
	}
	cutoff, err := strconv.ParseInt("0"+retention, 10, 64)
	if err != nil || cutoff < 0 {
		return status, errors.New("stored retention cutoff is invalid")
	}
	cutoff = max(cutoff, n.service.logReadStart())
	for index := range status.Sources {
		source := &status.Sources[index]
		if source.State != "available" {
			continue
		}
		cursorName := "login_" + source.Table + "_cursor"
		raw, err := n.getMeta(ctx, cursorName)
		if err != nil {
			return status, err
		}
		cursor, err := strconv.ParseInt("0"+raw, 10, 64)
		if err != nil || cursor < 0 {
			return status, errors.New("stored login audit cursor is invalid")
		}
		if err := n.service.logs.queryRow(ctx, "SELECT COALESCE(MAX(id),0) FROM "+source.Table).Scan(&source.Watermark); err != nil {
			return status, err
		}
		if source.Watermark < cursor {
			return status, errors.New("native login audit sequence decreased; inspect source restoration")
		}
		source.Cursor = cursor
		column := func(name string) string { return nativeAuditOptional(n.service.logs.driver, source.Columns, name) }
		query := "SELECT id,created_at,user_id," + column("ip") + "," +
			column("user_agent") + "," + column("other") + "," +
			column("event_id") + "," + column("request_id") +
			" FROM " + source.Table + " WHERE id>? AND id<=?"
		args := []any{cursor, source.Watermark}
		if floor := n.service.logReadStart(); floor > 0 {
			query += " AND created_at>=?"
			args = append(args, floor)
		}
		if source.Table == "audit_logs" {
			query += " AND category='login' AND action='login' AND success=?"
			args = append(args, true)
		} else {
			query += " AND type=7"
		}
		query += " ORDER BY id LIMIT 1000"
		for batchNumber := 0; batchNumber < nativeLoginBatchLimit; batchNumber++ {
			if err := ctx.Err(); err != nil {
				return status, err
			}
			args[0] = cursor
			rows, err := n.service.logs.query(ctx, query, args...)
			if err != nil {
				return status, err
			}
			batch := make([]nativeLoginAuditRow, 0, nativeLoginBatchSize)
			for rows.Next() {
				var row nativeLoginAuditRow
				if err := rows.Scan(&row.id, &row.at, &row.user, &row.ip, &row.agent, &row.other, &row.event, &row.request); err != nil {
					_ = rows.Close()
					return status, err
				}
				batch = append(batch, row)
			}
			if err := errors.Join(rows.Err(), rows.Close()); err != nil {
				return status, err
			}
			events := make([]networkEvent, 0, len(batch))
			for _, row := range batch {
				if row.id <= cursor {
					return status, errors.New("native login audit source order is invalid")
				}
				if row.at >= cutoff {
					event, err := nativeLoginEvent(row, source.Table)
					if err != nil {
						return status, err
					}
					events = append(events, event)
				}
				cursor = row.id
			}
			if len(batch) < nativeLoginBatchSize {
				cursor = source.Watermark
			}
			if err := n.saveNetworkBatch(ctx, events, cursorName, cursor); err != nil {
				return status, err
			}
			source.Cursor = cursor
			status.Imported += int64(len(events))
			if cursor == source.Watermark {
				break
			}
			if batchNumber+1 == nativeLoginBatchLimit {
				status.Complete = false
			}
		}
	}
	status.LastSync = n.clock().Unix()
	status.Message = "已同步原生成功登录；原生来源不提供失败尝试或稳定 BrowserID。"
	if !status.Complete {
		status.Message = "原生成功登录仍在分批导入；已提交事件保留，后台将从游标继续。"
	}
	n.saveNativeLoginAuditStatus(status)
	return status, nil
}
