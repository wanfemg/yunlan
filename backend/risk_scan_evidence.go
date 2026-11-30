package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

type riskGlobalFailureContext struct {
	Kind                string  `json:"kind"`
	Key                 string  `json:"key"`
	Calls               int     `json:"calls"`
	Failures            int     `json:"failures"`
	Users               int     `json:"users"`
	FailureUsers        int     `json:"failure_users"`
	PreviousCalls       int     `json:"previous_calls"`
	PreviousFailures    int     `json:"previous_failures"`
	FailureRate         float64 `json:"failure_rate"`
	PreviousFailureRate float64 `json:"previous_failure_rate"`
	ExplainedFailures   int     `json:"explained_failures"`
}

type riskPreparedScanEvidence struct {
	Users                       map[int64]riskUserState
	Reviews                     map[int64]*riskReviewRecord
	Fingerprints                map[int64]string
	RulesFingerprints           map[int64]string
	MultiAccountFingerprints    map[int64]string
	Groups                      [][]int64
	key                         string
	start                       int64
	end                         int64
	related                     *riskRelatedIndex
	historyComplete             bool
	multiAccountStart           int64
	multiAccountRelated         *riskRelatedIndex
	multiAccountHistoryComplete bool
	globalFailures              map[int64][]riskGlobalFailureContext
	failuresExplained           map[int64]bool
}

func riskEvidenceDigest(value any) string {
	payload, _ := json.Marshal(value)
	digest := sha256.Sum256(payload)
	return hex.EncodeToString(digest[:])
}

func riskEvidenceRuleConfig(config riskConfig) riskConfig {
	config.AI = riskAIConfig{}
	config.Enabled, config.AutoExecute, config.DryRun = false, false, false
	config.ScanIntervalSeconds = 0
	config.Whitelist = append([]int64(nil), config.Whitelist...)
	sort.Slice(config.Whitelist, func(i, j int) bool { return config.Whitelist[i] < config.Whitelist[j] })
	return config
}

func riskMultiAccountUserFingerprint(config riskConfig, index *riskRelatedIndex, userID, floor int64, complete bool) string {
	if !config.MultiAccountEnabled || index == nil || len(index.byUser[userID]) == 0 {
		return ""
	}
	window := config.MultiAccountWindowSeconds
	if window <= 0 {
		window = riskAccountMatrixDefaultWindow
	}
	relations := make([]string, 0, len(index.byUser[userID]))
	for _, group := range index.byUser[userID] {
		relations = append(relations, group.fingerprint)
	}
	sort.Strings(relations)
	return riskEvidenceDigest(struct {
		Revision  int
		UserID    int64
		Window    int64
		Floor     int64
		Complete  bool
		Relations []string
	}{riskDetectionRevision, userID, window, floor, complete, relations})
}

type riskGlobalFailureBucket struct {
	context      riskGlobalFailureContext
	users        map[int64]int
	failureUsers map[int64]int
	failedEvents map[int64]map[string]bool
}

func riskFailureDimensions(event networkEvent) []riskDirectRelation {
	dimensions := make([]riskDirectRelation, 0, 2)
	if model := strings.TrimSpace(event.Metadata["model"]); model != "" {
		dimensions = append(dimensions, riskDirectRelation{"model", model})
	}
	if channel := strings.TrimSpace(event.Metadata["channel_id"]); channel != "" {
		dimensions = append(dimensions, riskDirectRelation{"channel", channel})
	}
	return dimensions
}

func riskGlobalFailureEvidence(
	events []networkEvent, start, end, floor int64, config riskConfig,
) (map[int64][]riskGlobalFailureContext, map[int64]bool) {
	buckets := map[string]*riskGlobalFailureBucket{}
	failures := map[int64]map[string]bool{}
	seen := map[string]bool{}
	for _, event := range events {
		if event.Source != networkSourceCall || event.UserID <= 0 || event.OccurredAt < max(floor, start-(end-start)) ||
			event.OccurredAt >= end || event.Result != "success" && event.Result != "failure" {
			continue
		}
		eventKey := networkEventKey(event)
		if seen[eventKey] {
			continue
		}
		seen[eventKey] = true
		current := event.OccurredAt >= start
		failed := event.Result == "failure"
		if current && failed {
			if failures[event.UserID] == nil {
				failures[event.UserID] = map[string]bool{}
			}
			failures[event.UserID][eventKey] = true
		}
		for _, dimension := range riskFailureDimensions(event) {
			key := dimension.kind + ":" + dimension.key
			bucket := buckets[key]
			if bucket == nil {
				bucket = &riskGlobalFailureBucket{
					context: riskGlobalFailureContext{Kind: dimension.kind, Key: riskEvidenceDigest(key)[:16]},
					users:   map[int64]int{}, failureUsers: map[int64]int{}, failedEvents: map[int64]map[string]bool{},
				}
				buckets[key] = bucket
			}
			if !current {
				bucket.context.PreviousCalls++
				if failed {
					bucket.context.PreviousFailures++
				}
				continue
			}
			bucket.context.Calls++
			bucket.users[event.UserID]++
			if failed {
				bucket.context.Failures++
				bucket.failureUsers[event.UserID]++
				if bucket.failedEvents[event.UserID] == nil {
					bucket.failedEvents[event.UserID] = map[string]bool{}
				}
				bucket.failedEvents[event.UserID][eventKey] = true
			}
		}
	}
	contexts := map[int64][]riskGlobalFailureContext{}
	explained := map[int64]map[string]bool{}
	for _, bucket := range buckets {
		stats := &bucket.context
		stats.Users, stats.FailureUsers = len(bucket.users), len(bucket.failureUsers)
		if stats.Users < 3 || stats.FailureUsers < 3 || stats.Calls < max(6, config.ReviewRules.ModelMinCalls) ||
			stats.PreviousCalls < max(3, config.ReviewRules.ModelMinCalls) {
			continue
		}
		stats.FailureRate = float64(stats.Failures) / float64(stats.Calls)
		stats.PreviousFailureRate = float64(stats.PreviousFailures) / float64(stats.PreviousCalls)
		threshold := max(config.ReviewRules.FailureRateThreshold, config.ReviewRules.ModelFailureRateThreshold)
		if stats.FailureRate < threshold || stats.FailureRate-stats.PreviousFailureRate < config.ReviewRules.FailureRateIncrease {
			continue
		}
		deterioratedUsers := 0
		for id, count := range bucket.users {
			if count >= 2 && float64(bucket.failureUsers[id])/float64(count) >= threshold {
				deterioratedUsers++
			}
		}
		if deterioratedUsers < 3 {
			continue
		}
		for id, failedEvents := range bucket.failedEvents {
			item := *stats
			item.ExplainedFailures = len(failedEvents)
			contexts[id] = append(contexts[id], item)
			if explained[id] == nil {
				explained[id] = map[string]bool{}
			}
			for key := range failedEvents {
				explained[id][key] = true
			}
		}
	}
	fullyExplained := make(map[int64]bool, len(explained))
	for id, values := range contexts {
		sort.Slice(values, func(i, j int) bool {
			if values[i].Kind != values[j].Kind {
				return values[i].Kind < values[j].Kind
			}
			return values[i].Key < values[j].Key
		})
		fullyExplained[id] = len(failures[id]) > 0 && len(explained[id]) == len(failures[id])
	}
	return contexts, fullyExplained
}

func (store *riskControlStore) scanUserStates(ctx context.Context, ids []int64) (map[int64]riskUserState, map[int64]bool, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	result := make(map[int64]riskUserState, len(ids))
	if store.readUser != nil {
		for _, id := range ids {
			if err := ctx.Err(); err != nil {
				return nil, nil, err
			}
			user, err := store.user(ctx, id)
			if err != nil {
				var recordError *riskError
				var userError *managedUserError
				if errors.As(err, &recordError) && recordError.Status == http.StatusNotFound ||
					errors.As(err, &userError) && userError.Status == http.StatusNotFound {
					continue
				}
				return nil, nil, err
			}
			result[id] = user
		}
		return result, nil, nil
	}
	users, err := store.service.managedUsers(ctx, 0)
	if err != nil {
		return nil, nil, err
	}
	wanted := make(map[int64]bool, len(ids))
	for _, id := range ids {
		wanted[id] = true
	}
	known := make(map[int64]bool, len(users))
	for _, user := range users {
		known[user.ID] = true
		if wanted[user.ID] {
			result[user.ID] = riskUserState{ID: user.ID, Username: user.Username, Status: user.Status,
				Role: user.Role, AuthVersion: user.AuthVersion, AuthVersionKnown: user.AuthVersionKnown}
		}
	}
	return result, known, nil
}

func (store *riskControlStore) scanUserReviews(ctx context.Context, ids []int64) (map[int64]*riskReviewRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	if err := store.ensure(ctx); err != nil {
		return nil, err
	}
	payloads := make(map[string]json.RawMessage, len(ids))
	if store.service.config.Mode == "demo" {
		store.mu.Lock()
		for _, id := range ids {
			key := "review:user:" + strconv.FormatInt(id, 10)
			if payload := store.docs[key]; payload != nil {
				payloads[key] = append(json.RawMessage(nil), payload...)
			}
		}
		store.mu.Unlock()
	} else {
		for offset := 0; offset < len(ids); offset += 200 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			batch := ids[offset:min(offset+200, len(ids))]
			args := make([]any, len(batch))
			for index, id := range batch {
				args[index] = "review:user:" + strconv.FormatInt(id, 10)
			}
			rows, err := store.service.management.query(ctx,
				"SELECT state_key,payload FROM siteadmin_risk_state WHERE state_key IN ("+
					strings.TrimSuffix(strings.Repeat("?,", len(batch)), ",")+")", args...)
			if err != nil {
				return nil, riskFailure(http.StatusServiceUnavailable, "risk review records are unavailable")
			}
			for rows.Next() {
				var key string
				var payload []byte
				if err := rows.Scan(&key, &payload); err != nil {
					_ = rows.Close()
					return nil, riskFailure(http.StatusServiceUnavailable, "risk review records are unavailable")
				}
				payloads[key] = payload
			}
			if err := errors.Join(rows.Err(), rows.Close()); err != nil {
				return nil, riskFailure(http.StatusServiceUnavailable, "risk review records are unavailable")
			}
		}
	}
	result := make(map[int64]*riskReviewRecord, len(payloads))
	for _, id := range ids {
		payload := payloads["review:user:"+strconv.FormatInt(id, 10)]
		if payload == nil {
			continue
		}
		var review riskReviewRecord
		if json.Unmarshal(payload, &review) != nil || review.UserID != id ||
			(review.Status != "pending" && review.Status != "confirmed" &&
				review.Status != "false_positive" && review.Status != "watching") {
			return nil, riskFailure(http.StatusServiceUnavailable, "risk review record is invalid")
		}
		result[id] = &review
	}
	return result, nil
}

func (s *dashboardService) prepareRiskScanEvidence(
	ctx context.Context, config riskConfig, ids []int64, end int64, snapshot *riskEventSnapshot,
) (*riskPreparedScanEvidence, error) {
	if snapshot == nil || s.network == nil {
		return nil, riskFailure(http.StatusServiceUnavailable, "risk event snapshot is unavailable")
	}
	unique := make(map[int64]bool, len(ids))
	selected := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id < 1 {
			return nil, riskFailure(http.StatusBadRequest, "scan user IDs must be positive")
		}
		if !unique[id] {
			unique[id] = true
			selected = append(selected, id)
		}
	}
	sort.Slice(selected, func(i, j int) bool { return selected[i] < selected[j] })
	start, end := s.clampLogWindow(end-config.WindowSeconds, end)
	floor := s.logReadStart()
	rules := riskEvidenceRuleConfig(config)
	key := riskEvidenceDigest(struct {
		IDs        []int64
		Rules      riskConfig
		Start, End int64
		Floor      int64
	}{selected, rules, start, end, floor})
	snapshot.mu.Lock()
	cached := snapshot.prepared
	snapshot.mu.Unlock()
	if cached != nil && cached.key == key {
		return cached, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	users, knownUsers, err := s.riskModule().scanUserStates(ctx, selected)
	if err != nil {
		return nil, err
	}
	reviews, err := s.riskModule().scanUserReviews(ctx, selected)
	if err != nil {
		return nil, err
	}
	complete, err := snapshot.historyCompleteFor(ctx, s.network, start-(end-start))
	if err != nil {
		return nil, err
	}
	relationEvents := snapshot.events
	if knownUsers != nil {
		relationEvents = make([]networkEvent, 0, len(snapshot.events))
		for _, event := range snapshot.events {
			if event.UserID <= 0 || knownUsers[event.UserID] {
				relationEvents = append(relationEvents, event)
			}
		}
	}
	relationIndex := func(start, end int64) *riskRelatedIndex {
		if knownUsers == nil {
			return snapshot.relatedIndex(start, end)
		}
		related := newRiskRelatedIndex(relationEvents, start, end)
		snapshot.mu.Lock()
		if snapshot.related == nil {
			snapshot.related = map[string]*riskRelatedIndex{}
		}
		snapshot.related[fmt.Sprintf("%d:%d", start, end)] = related
		snapshot.mu.Unlock()
		return related
	}
	related := relationIndex(start, end)
	prepared := &riskPreparedScanEvidence{
		Users: users, Reviews: reviews, Fingerprints: make(map[int64]string, len(users)),
		RulesFingerprints:        make(map[int64]string, len(users)),
		MultiAccountFingerprints: make(map[int64]string, len(users)), Groups: [][]int64{},
		key: key, start: start, end: end, related: related, historyComplete: complete,
		globalFailures: map[int64][]riskGlobalFailureContext{}, failuresExplained: map[int64]bool{},
	}
	groupIndex := related
	if config.MultiAccountEnabled {
		prepared.multiAccountStart, _ = s.riskMultiAccountWindow(config, end)
		prepared.multiAccountRelated = relationIndex(prepared.multiAccountStart, end)
		prepared.multiAccountHistoryComplete, err = snapshot.historyCompleteFor(ctx, s.network, prepared.multiAccountStart)
		if err != nil {
			return nil, err
		}
		groupIndex = prepared.multiAccountRelated
	}
	if complete {
		prepared.globalFailures, prepared.failuresExplained = riskGlobalFailureEvidence(relationEvents, start, end, floor, config)
	}
	memberSets := make(map[string]bool)
	for _, group := range groupIndex.groups {
		setKey := riskEvidenceDigest(group.memberIDs)
		if !memberSets[setKey] {
			memberSets[setKey] = true
			prepared.Groups = append(prepared.Groups, append([]int64(nil), group.memberIDs...))
		}
	}
	sort.Slice(prepared.Groups, func(i, j int) bool {
		left, right := prepared.Groups[i], prepared.Groups[j]
		for at := 0; at < min(len(left), len(right)); at++ {
			if left[at] != right[at] {
				return left[at] < right[at]
			}
		}
		return len(left) < len(right)
	})
	coverage := map[string]any{"complete": complete}
	for _, field := range []string{"history_scope", "call_source_capabilities", "retention_cutoff"} {
		if value, ok := snapshot.metadata[field]; ok {
			coverage[field] = value
		}
	}
	for _, id := range selected {
		user, exists := users[id]
		if !exists {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		eventDigests, knownBrowsers := []string{}, map[string]bool{}
		for _, event := range associateRiskAttempts(snapshot.userEvents(user), user) {
			if event.OccurredAt < floor || event.OccurredAt >= end {
				continue
			}
			if event.UserID == id && event.Source == networkSourceLogin &&
				event.Result == "success" && event.BrowserID != "" && event.OccurredAt < start {
				knownBrowsers[event.BrowserID] = true
			}
			phase := "current"
			if event.OccurredAt < start {
				if event.OccurredAt < start-(end-start) {
					continue
				}
				phase = "baseline"
			}
			eventDigests = append(eventDigests, phase+":"+riskEvidenceDigest(event))
		}
		for browser := range knownBrowsers {
			eventDigests = append(eventDigests, "known_browser:"+riskEvidenceDigest(browser))
		}
		sort.Strings(eventDigests)
		relations := make([]string, 0, len(prepared.related.byUser[id]))
		for _, group := range prepared.related.byUser[id] {
			relations = append(relations, "rule:"+group.fingerprint)
		}
		multiAccountComplete := false
		if prepared.multiAccountRelated != nil && len(prepared.multiAccountRelated.byUser[id]) > 0 {
			for _, group := range prepared.multiAccountRelated.byUser[id] {
				relations = append(relations, "multi_account:"+group.fingerprint)
			}
			multiAccountComplete = prepared.multiAccountHistoryComplete
		}
		sort.Strings(relations)
		base := riskEvidenceDigest(struct {
			Revision             int
			Rules                riskConfig
			Floor                int64
			User                 riskUserState
			Events               []string
			Relations            []string
			Coverage             map[string]any
			Failures             []riskGlobalFailureContext
			MultiAccountComplete bool
		}{riskDetectionRevision, rules, floor, user, eventDigests, relations, coverage, prepared.globalFailures[id], multiAccountComplete})
		prepared.RulesFingerprints[id] = base
		prepared.MultiAccountFingerprints[id] = riskMultiAccountUserFingerprint(config, prepared.multiAccountRelated,
			id, floor, prepared.multiAccountHistoryComplete)
		prepared.Fingerprints[id] = riskEvidenceDigest(struct {
			Rules  string
			Review *riskReviewRecord
		}{base, reviews[id]})
	}
	snapshot.mu.Lock()
	snapshot.prepared = prepared
	snapshot.mu.Unlock()
	return prepared, nil
}

func (s *dashboardService) enrichRiskPreparedAssessment(
	ctx context.Context, assessment *riskAssessment, config riskConfig, prepared *riskPreparedScanEvidence,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if assessment == nil || prepared == nil {
		return riskFailure(http.StatusServiceUnavailable, "risk prepared evidence is unavailable")
	}
	assessment.EvidenceFingerprint = prepared.Fingerprints[assessment.UserID]
	assessment.RulesFingerprint = prepared.RulesFingerprints[assessment.UserID]
	assessment.LatestReview = prepared.Reviews[assessment.UserID]
	assessment.MultiAccountWindowStart, assessment.MultiAccountWindowEnd = 0, 0
	assessment.MultiAccountWindowSeconds = 0
	assessment.MultiAccountHistoryComplete = false
	assessment.MultiAccountFingerprint = prepared.MultiAccountFingerprints[assessment.UserID]
	assessment.MultiAccountEvidence = []riskRelatedEvidence{}
	assessment.MultiAccountEvidenceTruncated = false
	if config.MultiAccountEnabled {
		assessment.MultiAccountWindowStart, assessment.MultiAccountWindowEnd = prepared.multiAccountStart, prepared.end
		assessment.MultiAccountWindowSeconds = config.MultiAccountWindowSeconds
		if assessment.MultiAccountWindowSeconds <= 0 {
			assessment.MultiAccountWindowSeconds = riskAccountMatrixDefaultWindow
		}
		assessment.MultiAccountHistoryComplete = prepared.multiAccountHistoryComplete
		assessment.MultiAccountEvidence, assessment.MultiAccountEvidenceTruncated =
			riskRelatedEvidenceForUser(prepared.multiAccountRelated, assessment.UserID)
		if len(assessment.MultiAccountEvidence) > 0 {
			assessment.DataNotes = append(assessment.DataNotes,
				"多号复核使用独立关联窗口；共享出口只用于筛选待复核账号，不增加规则分数或自动处置资格。")
			if !prepared.multiAccountHistoryComplete {
				assessment.DataNotes = append(assessment.DataNotes, "多号复核窗口的历史覆盖不完整，未观察到的关联不能视为不存在。")
			}
		}
		if assessment.MultiAccountEvidenceTruncated {
			assessment.DataNotes = append(assessment.DataNotes,
				"多号关联证据优先展示登录时间与客户端组合，最多 10 组、每组 20 个账号；扫描分组和证据指纹仍覆盖全部直接关系。")
		}
	}
	assessment.Review = nil
	if review := assessment.LatestReview; review != nil && review.RuleVersion == config.Version &&
		review.DetectionRevision == riskDetectionRevision &&
		(review.RulesFingerprint != "" && review.RulesFingerprint == assessment.RulesFingerprint ||
			assessment.ID != "" && review.AssessmentID == assessment.ID) {
		assessment.Review = review
	}
	contexts := prepared.globalFailures[assessment.UserID]
	assessment.GlobalFailures = append([]riskGlobalFailureContext{}, contexts[:min(20, len(contexts))]...)
	if len(contexts) > 0 {
		assessment.DataNotes = append(assessment.DataNotes,
			"多个账号在相同模型或渠道出现共同失败率上升；这是服务故障背景，不作为账号滥用证据。")
	}
	if len(contexts) > 20 {
		assessment.DataNotes = append(assessment.DataNotes, fmt.Sprintf("共有 %d 组共同故障背景，展示前 20 组；解释检查仍覆盖全部组。", len(contexts)))
	}
	if prepared.failuresExplained[assessment.UserID] {
		remaining := make([]riskFinding, 0, len(assessment.Findings))
		for _, finding := range assessment.Findings {
			if finding.ID != "call_failure_rate_spike" && finding.ID != "model_failure_concentration" {
				remaining = append(remaining, finding)
			}
		}
		if len(remaining) != len(assessment.Findings) {
			assessment.Findings = remaining
			assessment.DataNotes = append(assessment.DataNotes,
				"本账号当前失败调用均被上述共同故障解释，已撤下失败率/模型失败复核线索；独立的令牌、速率及登录证据仍保留。")
			finalizeRiskAssessment(assessment)
		}
	}
	return nil
}
