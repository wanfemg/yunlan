package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
)

const riskAccountMatrixDefaultWindow = int64(7 * 86400)

type riskAccountEvidence struct {
	Type        string   `json:"type"`
	Strength    string   `json:"strength"`
	Description string   `json:"description"`
	Key         string   `json:"key"`
	Source      string   `json:"source"`
	Events      int      `json:"events"`
	Users       int      `json:"users"`
	FirstSeen   int64    `json:"first_seen"`
	LastSeen    int64    `json:"last_seen"`
	EventIDs    []string `json:"event_ids"`
	Truncated   bool     `json:"truncated"`
}

type riskAccountMatrixMember struct {
	User             managedUserRecord   `json:"user"`
	Browsers         []string            `json:"browser_ids,omitempty"`
	LoginIPs         []string            `json:"login_ips,omitempty"`
	CallIPs          []string            `json:"call_ips,omitempty"`
	Tokens           []string            `json:"token_ids,omitempty"`
	InviterID        int64               `json:"inviter_id,omitempty"`
	LoginEvents      int                 `json:"login_events"`
	CallEvents       int                 `json:"call_events"`
	FirstSeen        int64               `json:"first_seen"`
	LastSeen         int64               `json:"last_seen"`
	DetailsTruncated bool                `json:"details_truncated"`
	AIReview         *riskMatrixAIReview `json:"ai_review,omitempty"`
}

type riskAccountMatrixGroup struct {
	ID                string                    `json:"id"`
	Strength          string                    `json:"strength"`
	Level             string                    `json:"level"`
	Reason            string                    `json:"reason"`
	Members           []riskAccountMatrixMember `json:"members"`
	Evidence          []riskAccountEvidence     `json:"evidence"`
	TotalUsers        int                       `json:"total_users"`
	TotalEvents       int                       `json:"total_events"`
	LoginEvents       int                       `json:"login_events"`
	CallEvents        int                       `json:"call_events"`
	FirstSeen         int64                     `json:"first_seen"`
	LastSeen          int64                     `json:"last_seen"`
	Truncated         bool                      `json:"truncated"`
	EvidenceTruncated bool                      `json:"evidence_truncated"`
	AIReview          *riskMatrixAISummary      `json:"ai_review,omitempty"`
}

type riskAccountMatrixCoverage struct {
	LoginEvents       int `json:"login_events"`
	CallEvents        int `json:"call_events"`
	NativeLoginEvents int `json:"native_login_events"`
	BrowserEvents     int `json:"browser_events"`
	UserAgentEvents   int `json:"user_agent_events"`
	MissingIPEvents   int `json:"missing_ip_events"`
	InvalidIPEvents   int `json:"invalid_ip_events"`
	NonPublicIPEvents int `json:"non_public_ip_events"`
	UnknownUserEvents int `json:"unknown_user_events"`
}

type riskAccountMatrixData struct {
	AsOf            int64                     `json:"as_of"`
	WindowStart     int64                     `json:"window_start"`
	WindowEnd       int64                     `json:"window_end"`
	LogReadStart    int64                     `json:"log_read_start"`
	Timezone        string                    `json:"timezone"`
	HistoryComplete bool                      `json:"history_complete"`
	Groups          []riskAccountMatrixGroup  `json:"groups"`
	Warnings        []string                  `json:"warnings"`
	TotalGroups     int                       `json:"total_groups"`
	AllGroups       int                       `json:"all_groups"`
	LinkedUsers     int                       `json:"linked_users"`
	Truncated       bool                      `json:"truncated"`
	Limit           int                       `json:"limit"`
	Offset          int                       `json:"offset"`
	HasMore         bool                      `json:"has_more"`
	Coverage        riskAccountMatrixCoverage `json:"coverage"`
	LoginAudit      nativeLoginAuditStatus    `json:"login_audit"`
	SyncState       string                    `json:"sync_state"`
}

type riskAccountMatrixOptions struct {
	Start, End    int64
	Relation      string
	Strength      string
	Search        string
	MinUsers      int
	Limit, Offset int
}

func riskAccountAppendUnique(values []string, value string) []string {
	if value == "" {
		return values
	}
	for _, current := range values {
		if current == value {
			return values
		}
	}
	return append(values, value)
}

func matrixStrengthRank(strength string) int {
	return map[string]int{"high": 3, "medium": 2, "low": 1}[strength]
}

func matrixEvidenceDefinition(kind string) (string, string, string) {
	switch kind {
	case "shared_verified_browser_id":
		return "high", networkSourceLogin, "历史已验证 BrowserID 在窗口内成功登录多个账号；不是硬件身份。"
	case "shared_token":
		return "high", networkSourceCall, "同一调用令牌在窗口内关联多个账号；共享服务仍需人工核实。"
	case "shared_login_ip":
		return "low", networkSourceLogin, "成功登录使用同一公网 IP；家庭、公司、校园或代理出口均可能共享。"
	default:
		return "low", networkSourceCall, "调用记录使用同一公网出口；不等于用户登录位置或同一使用者。"
	}
}

type matrixEvidenceBucket struct {
	evidence riskAccountEvidence
	users    map[int64]bool
	events   map[string]networkEvent
}

func buildRiskAccountMatrix(users []managedUserRecord, events []networkEvent, start, end int64) riskAccountMatrixData {
	data := riskAccountMatrixData{
		AsOf: end - 1, WindowStart: start, WindowEnd: end,
		Groups: []riskAccountMatrixGroup{},
		Warnings: []string{
			"关系只反映窗口内直接证据，不证明同一自然人，所有关联组仅供人工复核。",
			"共享 IP 属于弱线索；同一 User-Agent 不会建立账号或设备关联。",
			"原生登录审计只记录成功登录，不提供失败尝试或稳定 BrowserID；历史 BrowserID 单独保留。",
		},
	}
	members := map[int64]*riskAccountMatrixMember{}
	for _, user := range users {
		members[user.ID] = &riskAccountMatrixMember{User: user, InviterID: user.InviterID}
	}
	buckets := map[string]*matrixEvidenceBucket{}
	seen := map[string]bool{}
	addEvidence := func(kind, key string, event networkEvent) {
		id := kind + ":" + key
		bucket := buckets[id]
		if bucket == nil {
			strength, source, description := matrixEvidenceDefinition(kind)
			bucket = &matrixEvidenceBucket{
				evidence: riskAccountEvidence{Type: kind, Key: key, Strength: strength, Source: source, Description: description},
				users:    map[int64]bool{}, events: map[string]networkEvent{},
			}
			buckets[id] = bucket
		}
		bucket.users[event.UserID] = true
		bucket.events[networkEventKey(event)] = event
	}
	for _, event := range events {
		if event.OccurredAt < start || event.OccurredAt >= end || !validNetworkSource(event.Source) ||
			event.Source == networkSourceLogin && event.Result != "success" {
			continue
		}
		key := networkEventKey(event)
		if seen[key] {
			continue
		}
		seen[key] = true
		member := members[event.UserID]
		if member == nil || event.UserID <= 0 {
			data.Coverage.UnknownUserEvents++
			continue
		}
		if member.FirstSeen == 0 || event.OccurredAt < member.FirstSeen {
			member.FirstSeen = event.OccurredAt
		}
		member.LastSeen = max(member.LastSeen, event.OccurredAt)
		ip, class := classifyNetworkIP(event.IP)
		switch class {
		case "missing":
			data.Coverage.MissingIPEvents++
		case "invalid":
			data.Coverage.InvalidIPEvents++
		default:
			if class != "public" {
				data.Coverage.NonPublicIPEvents++
			}
		}
		if event.Source == networkSourceLogin {
			member.LoginEvents++
			data.Coverage.LoginEvents++
			if event.Metadata["ip_source"] == "newapi_native_login_audit" {
				data.Coverage.NativeLoginEvents++
			}
			if event.UserAgent != "" {
				data.Coverage.UserAgentEvents++
			}
			if class != "missing" && class != "invalid" {
				member.LoginIPs = riskAccountAppendUnique(member.LoginIPs, ip)
			}
			if event.BrowserID != "" {
				data.Coverage.BrowserEvents++
				member.Browsers = riskAccountAppendUnique(member.Browsers, event.BrowserID)
			}
		} else {
			member.CallEvents++
			data.Coverage.CallEvents++
			if class != "missing" && class != "invalid" {
				member.CallIPs = riskAccountAppendUnique(member.CallIPs, ip)
			}
			if event.TokenID > 0 {
				token := strconv.FormatInt(event.TokenID, 10)
				member.Tokens = riskAccountAppendUnique(member.Tokens, token)
			}
		}
		for _, relation := range riskDirectRelations(event) {
			addEvidence(relation.kind, relation.key, event)
		}
	}
	// Identical member sets combine evidence; overlapping sets remain separate
	// to avoid claiming a relationship through an unobserved transitive link.
	groups := map[string]*riskAccountMatrixGroup{}
	groupEvents := map[string]map[string]networkEvent{}
	for _, bucket := range buckets {
		if len(bucket.users) < 2 {
			continue
		}
		ids := make([]int64, 0, len(bucket.users))
		for id := range bucket.users {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		parts := make([]string, len(ids))
		for index, id := range ids {
			parts[index] = strconv.FormatInt(id, 10)
		}
		setKey := strings.Join(parts, ",")
		group := groups[setKey]
		if group == nil {
			hash := sha256.Sum256([]byte(setKey))
			group = &riskAccountMatrixGroup{
				ID: fmt.Sprintf("accounts-%x", hash[:8]), Level: "review", Strength: "low",
				Reason:  "同一账号集合的直接证据已合并；重叠但不相同的集合分别展示。",
				Members: []riskAccountMatrixMember{}, Evidence: []riskAccountEvidence{}, TotalUsers: len(ids),
			}
			for _, id := range ids {
				group.Members = append(group.Members, *members[id])
			}
			groups[setKey], groupEvents[setKey] = group, map[string]networkEvent{}
		}
		evidence := bucket.evidence
		evidence.Events, evidence.Users = len(bucket.events), len(bucket.users)
		evidence.EventIDs = []string{}
		for key, event := range bucket.events {
			evidence.EventIDs = append(evidence.EventIDs, event.ID)
			if evidence.FirstSeen == 0 || event.OccurredAt < evidence.FirstSeen {
				evidence.FirstSeen = event.OccurredAt
			}
			evidence.LastSeen = max(evidence.LastSeen, event.OccurredAt)
			groupEvents[setKey][key] = event
		}
		sort.Strings(evidence.EventIDs)
		evidence.Truncated = len(evidence.EventIDs) > 20
		evidence.EventIDs = evidence.EventIDs[:min(20, len(evidence.EventIDs))]
		group.Evidence = append(group.Evidence, evidence)
		if matrixStrengthRank(evidence.Strength) > matrixStrengthRank(group.Strength) {
			group.Strength = evidence.Strength
		}
	}
	linked := map[int64]bool{}
	for key, group := range groups {
		for _, event := range groupEvents[key] {
			group.TotalEvents++
			if event.Source == networkSourceLogin {
				group.LoginEvents++
			} else {
				group.CallEvents++
			}
			if group.FirstSeen == 0 || event.OccurredAt < group.FirstSeen {
				group.FirstSeen = event.OccurredAt
			}
			group.LastSeen = max(group.LastSeen, event.OccurredAt)
		}
		sort.Slice(group.Evidence, func(i, j int) bool {
			left, right := group.Evidence[i], group.Evidence[j]
			if left.Strength != right.Strength {
				return matrixStrengthRank(left.Strength) > matrixStrengthRank(right.Strength)
			}
			if left.Type != right.Type {
				return left.Type < right.Type
			}
			return left.Key < right.Key
		})
		for index := range group.Members {
			member := &group.Members[index]
			linked[member.User.ID] = true
			for _, values := range [][]string{member.Browsers, member.LoginIPs, member.CallIPs, member.Tokens} {
				sort.Strings(values)
			}
		}
		data.Groups = append(data.Groups, *group)
	}
	sort.Slice(data.Groups, func(i, j int) bool {
		left, right := data.Groups[i], data.Groups[j]
		if left.Strength != right.Strength {
			return matrixStrengthRank(left.Strength) > matrixStrengthRank(right.Strength)
		}
		if left.TotalUsers != right.TotalUsers {
			return left.TotalUsers > right.TotalUsers
		}
		if left.LastSeen != right.LastSeen {
			return left.LastSeen > right.LastSeen
		}
		return left.ID < right.ID
	})
	data.LinkedUsers, data.AllGroups = len(linked), len(data.Groups)
	return data
}

func filterRiskAccountMatrix(data riskAccountMatrixData, options riskAccountMatrixOptions) riskAccountMatrixData {
	options.Limit = min(100, max(1, options.Limit))
	options.Offset = max(0, options.Offset)
	options.MinUsers = max(2, options.MinUsers)
	matched := []riskAccountMatrixGroup{}
	search := strings.ToLower(strings.TrimSpace(options.Search))
	for _, group := range data.Groups {
		if group.TotalUsers < options.MinUsers || options.Strength != "" && options.Strength != "all" && group.Strength != options.Strength {
			continue
		}
		relation := options.Relation == "" || options.Relation == "all" || options.Relation == "multiple" && len(group.Evidence) > 1
		text := group.ID
		for _, evidence := range group.Evidence {
			relation = relation || options.Relation == evidence.Type
			text += " " + evidence.Key
		}
		for _, member := range group.Members {
			text += fmt.Sprintf(" %d %s %s %s %s", member.User.ID, member.User.Username,
				member.User.DisplayName, member.User.Email, member.User.Group)
		}
		if !relation || search != "" && !strings.Contains(strings.ToLower(text), search) {
			continue
		}
		group.Members = append([]riskAccountMatrixMember(nil), group.Members...)
		group.Evidence = append([]riskAccountEvidence(nil), group.Evidence...)
		matched = append(matched, group)
	}
	data.TotalGroups, data.Limit, data.Offset = len(matched), options.Limit, options.Offset
	offset := min(options.Offset, len(matched))
	data.Groups = matched[offset:min(offset+options.Limit, len(matched))]
	data.HasMore = offset+len(data.Groups) < len(matched)
	data.Truncated = false
	for index := range data.Groups {
		group := &data.Groups[index]
		group.Truncated = len(group.Members) > 100
		group.Members = group.Members[:min(100, len(group.Members))]
		group.EvidenceTruncated = len(group.Evidence) > 100
		group.Evidence = group.Evidence[:min(100, len(group.Evidence))]
		for memberIndex := range group.Members {
			member := &group.Members[memberIndex]
			member.DetailsTruncated = len(member.Browsers) > 50 || len(member.LoginIPs) > 50 || len(member.CallIPs) > 50 || len(member.Tokens) > 50
			member.Browsers = member.Browsers[:min(50, len(member.Browsers))]
			member.LoginIPs = member.LoginIPs[:min(50, len(member.LoginIPs))]
			member.CallIPs = member.CallIPs[:min(50, len(member.CallIPs))]
			member.Tokens = member.Tokens[:min(50, len(member.Tokens))]
		}
	}
	return data
}

func (s *dashboardService) riskAccountMatrix(ctx context.Context, asOf int64) (riskAccountMatrixData, error) {
	return s.riskAccountMatrixWithOptions(ctx, riskAccountMatrixOptions{
		Start: max(int64(0), asOf-riskAccountMatrixDefaultWindow), End: asOf,
		Limit: 20, MinUsers: 2,
	})
}

func (s *dashboardService) riskAccountMatrixWithOptions(ctx context.Context, options riskAccountMatrixOptions) (riskAccountMatrixData, error) {
	if s.network == nil {
		return riskAccountMatrixData{}, riskFailure(http.StatusServiceUnavailable, "network event collection is not initialized")
	}
	users, err := s.managedUsers(ctx, 0)
	if err != nil {
		return riskAccountMatrixData{}, err
	}
	options.Start, options.End = s.clampLogWindow(options.Start, options.End)
	events := []networkEvent{}
	if options.Start < options.End {
		events, err = s.riskEvents(ctx, options.Start, options.End)
		if err != nil {
			return riskAccountMatrixData{}, err
		}
	}
	data := buildRiskAccountMatrix(users, events, options.Start, options.End)
	data.HistoryComplete, err = s.network.historyCompleteFor(ctx, options.Start)
	if err != nil {
		return riskAccountMatrixData{}, err
	}
	data.Timezone, data.LogReadStart = s.config.Timezone, s.logReadStart()
	if data.Timezone == "" {
		data.Timezone = "UTC"
	}
	data.LoginAudit, data.SyncState = s.network.nativeLoginAuditStatus(), s.network.syncJobStatus().State
	if !data.HistoryComplete {
		data.Warnings = append(data.Warnings, "调用历史声明或保留范围未覆盖整个窗口，当前关系可能不完整。")
	}
	if data.Coverage.BrowserEvents == 0 {
		data.Warnings = append(data.Warnings, "当前窗口没有历史 BrowserID，已使用原生成功登录 IP 与调用令牌/出口分析。")
	}
	if err := s.enrichRiskMatrixAIReviews(ctx, &data, users, events); err != nil {
		return riskAccountMatrixData{}, err
	}
	return filterRiskAccountMatrix(data, options), nil
}

func riskAccountMatrixRequest(c *gin.Context, now int64) (riskAccountMatrixOptions, error) {
	options := riskAccountMatrixOptions{End: now + 1, Relation: c.DefaultQuery("relation", "all"),
		Strength: c.DefaultQuery("strength", "all"), Search: strings.TrimSpace(c.Query("search")), MinUsers: 2}
	durations := map[string]int64{"24h": 86400, "7d": riskAccountMatrixDefaultWindow, "30d": 30 * 86400}
	duration, found := durations[c.DefaultQuery("period", "7d")]
	if !found {
		return options, riskFailure(http.StatusBadRequest, "invalid matrix period")
	}
	options.Start = max(int64(0), options.End-duration)
	if c.Query("start") != "" || c.Query("end") != "" {
		start, firstErr := strconv.ParseInt(c.Query("start"), 10, 64)
		end, secondErr := strconv.ParseInt(c.Query("end"), 10, 64)
		if firstErr != nil || secondErr != nil || start < 0 || end <= start || end > now+1 || end-start > 90*86400 {
			return options, riskFailure(http.StatusBadRequest, "invalid matrix window")
		}
		options.Start, options.End = start, end
	}
	var err error
	options.Limit, err = positiveLogInt(c.Query("limit"), 20, 100)
	if err != nil {
		return options, riskFailure(http.StatusBadRequest, "invalid matrix page")
	}
	if c.Query("offset") != "" {
		options.Offset, err = strconv.Atoi(c.Query("offset"))
		if err != nil || options.Offset < 0 || options.Offset > 1000000 {
			return options, riskFailure(http.StatusBadRequest, "invalid matrix offset")
		}
	}
	options.MinUsers, err = positiveLogInt(c.Query("min_users"), 2, 10000)
	if err != nil || options.MinUsers < 2 {
		return options, riskFailure(http.StatusBadRequest, "invalid matrix member count")
	}
	if !map[string]bool{"all": true, "shared_verified_browser_id": true, "shared_token": true,
		"shared_login_ip": true, "shared_call_ip": true, "multiple": true}[options.Relation] ||
		!map[string]bool{"all": true, "high": true, "medium": true, "low": true}[options.Strength] ||
		!validLogFilter(options.Search, 128) {
		return options, riskFailure(http.StatusBadRequest, "invalid matrix filters")
	}
	return options, nil
}

func (s *dashboardService) riskAccountMatrixHTTP(c *gin.Context) {
	options, err := riskAccountMatrixRequest(c, s.riskModule().now().Unix())
	if err != nil {
		riskHTTPError(c, err)
		return
	}
	data, err := s.riskAccountMatrixWithOptions(c.Request.Context(), options)
	if err != nil {
		riskHTTPError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "data": data})
}
