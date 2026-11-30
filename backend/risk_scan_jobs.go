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
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

type riskScanRuntime struct {
	mu      sync.Mutex
	running map[string]context.CancelCauseFunc
}

var (
	errRiskScanCancelled = errors.New("scan cancellation requested")
	errRiskScanStale     = errors.New("scan policy or log range changed")
)

type riskScanCancel struct {
	RequestedAt int64 `json:"requested_at"`
}

type riskScanUserProgress struct {
	UserID              int64  `json:"user_id"`
	AssessmentID        string `json:"assessment_id"`
	RulesDone           bool   `json:"rules_done"`
	RuleError           bool   `json:"rule_error"`
	RuleHit             bool   `json:"rule_hit"`
	RuleAutoEligible    bool   `json:"rule_auto_eligible"`
	RuleAction          string `json:"rule_action"`
	AISelected          bool   `json:"ai_selected"`
	AIReviewed          bool   `json:"ai_reviewed"`
	ActionDone          bool   `json:"action_done"`
	ActionError         bool   `json:"action_error"`
	Banned              bool   `json:"banned"`
	Excluded            bool   `json:"excluded"`
	MultiAccountRelated bool   `json:"multi_account_related"`
	MultiAccountVerdict string `json:"multi_account_verdict,omitempty"`
}

type riskScanAIItem struct {
	ID            string   `json:"id"`
	UserIDs       []int64  `json:"user_ids"`
	AssessmentIDs []string `json:"assessment_ids"`
	Fingerprint   string   `json:"fingerprint"`
	State         string   `json:"state"`
}

func riskScanUserKey(jobID string, userID int64) string {
	return "scanuser:" + jobID + ":" + strconv.FormatInt(userID, 10)
}

func riskScanItemKey(jobID, itemID string) string { return "scanitem:" + jobID + ":" + itemID }

func riskScanAssessmentID(jobID string, userID int64) string {
	digest := sha256.Sum256([]byte(jobID + ":" + strconv.FormatInt(userID, 10)))
	return hex.EncodeToString(digest[:])
}

func riskScanMissingAccount(err error) bool {
	var classified *riskError
	return errors.As(err, &classified) && classified.Status == http.StatusNotFound
}

func (s *dashboardService) acquireRiskAssessmentLease(ctx context.Context, userID int64) (func(), error) {
	store := s.riskModule()
	owner, key := riskID("assessment-save"), "user:"+strconv.FormatInt(userID, 10)
	for {
		acquired, err := store.acquire(ctx, key, owner, 30)
		if err != nil {
			return nil, err
		}
		if acquired {
			return func() { store.release(context.Background(), key, owner) }, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func (s *dashboardService) saveRiskAssessmentWithReview(ctx context.Context, assessment *riskAssessment, records map[string]any) error {
	release, err := s.acquireRiskAssessmentLease(ctx, assessment.UserID)
	if err != nil {
		return err
	}
	defer release()
	review, err := s.riskModule().userReview(ctx, assessment.UserID)
	if err != nil {
		return err
	}
	assessment.LatestReview = review
	if review != nil && review.RuleVersion == assessment.RuleVersion &&
		review.DetectionRevision == assessment.DetectionRevision &&
		(review.AssessmentID == assessment.ID ||
			review.RulesFingerprint != "" && review.RulesFingerprint == assessment.RulesFingerprint) {
		assessment.Review = review
		if review.Status == "false_positive" {
			assessment.AutoEligible, assessment.ProposedAction = false, "observe"
		}
	}
	if records == nil {
		records = make(map[string]any)
	}
	records["assessment:"+assessment.ID] = assessment
	return s.riskModule().putMany(ctx, records)
}

func (s *dashboardService) createRiskScanWithOptions(ctx context.Context, config riskConfig, ids []int64, mode string, start, end int64) (riskScanJob, error) {
	config.AI = normalizeRiskAIConfig(config.AI)
	if mode == "" {
		mode = "incremental"
	}
	if mode != "incremental" && mode != "rules" && mode != "deep" && mode != "matrix" {
		return riskScanJob{}, riskFailure(http.StatusBadRequest, "unknown scan mode")
	}
	if (mode == "deep" || mode == "matrix") && len(ids) == 0 {
		return riskScanJob{}, riskFailure(http.StatusBadRequest, "selected-account scans require explicit user IDs")
	}
	now := s.riskModule().now().Unix()
	if end == 0 {
		end = now
	}
	if start == 0 {
		start = max(s.logReadStart(), end-config.WindowSeconds)
	}
	maxWindow := int64(30 * 86400)
	if mode == "matrix" {
		maxWindow = 90 * 86400
	}
	if start < s.logReadStart() || end > now+1 || start >= end || end-start > maxWindow {
		return riskScanJob{}, riskFailure(http.StatusBadRequest, "scan window is outside the readable log range")
	}
	config.WindowSeconds = end - start
	if mode == "matrix" {
		config.MultiAccountEnabled, config.MultiAccountWindowSeconds = true, end-start
	}
	if mode == "rules" {
		config.AutoExecute, config.DryRun = false, true
	}
	seen := make(map[int64]bool, len(ids))
	for _, id := range ids {
		if id <= 0 {
			return riskScanJob{}, riskFailure(http.StatusBadRequest, "scan user IDs must be positive")
		}
		seen[id] = true
	}
	if len(ids) == 0 {
		scopeStart := start
		if config.MultiAccountEnabled && mode != "rules" {
			multiStart, _ := s.riskMultiAccountWindow(config, end)
			scopeStart = min(scopeStart, multiStart)
		}
		events, err := s.riskEvents(ctx, scopeStart, end)
		if err != nil {
			return riskScanJob{}, err
		}
		for _, event := range events {
			if event.UserID > 0 && event.OccurredAt >= start {
				seen[event.UserID] = true
			}
		}
		if config.MultiAccountEnabled && mode != "rules" {
			multiStart, multiEnd := s.riskMultiAccountWindow(config, end)
			for _, group := range newRiskRelatedIndex(events, multiStart, multiEnd).groups {
				for _, id := range group.memberIDs {
					seen[id] = true
				}
			}
		}
		// Recheck recent candidates even when they have stopped producing logs.
		// Their new low result must supersede an old pending finding.
		latest, _, err := s.riskModule().recentRiskCandidateRecords(ctx, now-int64(riskCandidateLookback/time.Second), now, config)
		if err != nil {
			return riskScanJob{}, err
		}
		for id, record := range latest {
			if record.payload != nil {
				seen[id] = true
			}
		}
	}
	userIDs := make([]int64, 0, len(seen))
	for id := range seen {
		userIDs = append(userIDs, id)
	}
	sort.Slice(userIDs, func(i, j int) bool { return userIDs[i] < userIDs[j] })
	job := riskScanJob{
		ID: riskID("scan"), State: "pending", Mode: mode, Phase: "rules", Config: config,
		UserIDs: userIDs, Errors: []string{}, CreatedAt: now, UpdatedAt: now,
		WindowStart: start, WindowEnd: end, ReadFloor: s.logReadStart(), ItemIDs: []string{},
		ExplicitSelection: len(ids) > 0,
	}
	if err := s.riskModule().put(ctx, "job:"+job.ID, job); err != nil {
		return riskScanJob{}, err
	}
	return job, nil
}

func (s *dashboardService) riskRuleAssessment(ctx context.Context, userID int64, config riskConfig, id string, end int64,
	snapshot *riskEventSnapshot, prepared *riskPreparedScanEvidence) (riskAssessment, error) {
	user, found := prepared.Users[userID]
	if !found {
		return riskAssessment{}, riskFailure(http.StatusNotFound, "scan account is unavailable")
	}
	start, end := s.clampLogWindow(end-config.WindowSeconds, end)
	events := associateRiskAttempts(snapshot.userEvents(user), user)
	assessment := evaluateRiskEvents(userID, start, end, config, events)
	assessment.ID = id
	appendRiskRelatedEvidence(&assessment, config, snapshot.relatedIndex(start, end))
	var err error
	assessment.HistoryComplete, err = snapshot.historyCompleteFor(ctx, s.network, assessment.HistoryCoverageStart)
	if err != nil {
		return riskAssessment{}, err
	}
	if !assessment.HistoryComplete {
		assessment.AutoEligible = false
		if assessment.ProposedAction == "ban" {
			assessment.ProposedAction = "review"
		}
		assessment.DataNotes = append(assessment.DataNotes, "Historical call coverage does not cover both comparison windows; automatic actions are disabled.")
	}
	if user.Role >= 10 || user.Status != 1 {
		assessment.Whitelisted, assessment.AutoEligible, assessment.ProposedAction = true, false, "observe"
		if user.Status != 1 {
			assessment.DataNotes = append(assessment.DataNotes, "不可用账号已排除 AI 复核与自动处置。")
		}
	}
	if err := s.enrichRiskPreparedAssessment(ctx, &assessment, config, prepared); err != nil {
		return riskAssessment{}, err
	}
	if assessment.Review != nil && assessment.Review.Status == "false_positive" {
		assessment.AutoEligible, assessment.ProposedAction = false, "observe"
	}
	riskFinalizeDisposition(&assessment)
	return assessment, nil
}

func riskScanSelectAI(mode string, config riskConfig, assessment riskAssessment) bool {
	if mode == "rules" || !config.AI.Enabled || assessment.Whitelisted ||
		(assessment.Review != nil && assessment.Review.Status == "false_positive") {
		return false
	}
	return mode == "deep" || mode == "matrix" || assessment.Level == "medium" ||
		assessment.Level == "high" || assessment.ProposedAction == "review" || assessment.ProposedAction == "ban" ||
		config.MultiAccountEnabled && len(assessment.MultiAccountEvidence) > 0
}

func (s *dashboardService) riskScanCurrent(ctx context.Context, job riskScanJob) error {
	var signal riskScanCancel
	if _, err := s.riskModule().get(ctx, "scancancel:"+job.ID, &signal); err != nil {
		return err
	}
	if signal.RequestedAt > 0 {
		return errRiskScanCancelled
	}
	current, err := s.riskModule().config(ctx)
	if err != nil {
		return err
	}
	if current.Version != job.Config.Version || s.logReadStart() != job.ReadFloor {
		return errRiskScanStale
	}
	return ctx.Err()
}

func (s *dashboardService) watchRiskScan(ctx context.Context, cancel context.CancelCauseFunc, job riskScanJob, owner string, stopped chan<- struct{}) {
	defer close(stopped)
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	lastRenewed := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := s.riskScanCurrent(ctx, job); err != nil {
				cancel(err)
				return
			}
			if time.Since(lastRenewed) >= 30*time.Second {
				for _, key := range []string{"scan", "scanjob:" + job.ID} {
					held, err := s.riskModule().acquire(ctx, key, owner, 180)
					if err != nil || !held {
						cancel(riskFailure(http.StatusConflict, "scan lease was lost"))
						return
					}
				}
				lastRenewed = time.Now()
			}
		}
	}
}

func recountRiskScan(job *riskScanJob, users map[int64]*riskScanUserProgress, items map[string]*riskScanAIItem) {
	job.Scanned, job.Assessed, job.Banned, job.RulesChecked, job.RuleHits, job.AISkipped, job.AIAccounts = 0, 0, 0, 0, 0, 0, 0
	job.AccountsExcluded = 0
	job.MultiAccountAccounts, job.AIMultiAccountSuspected, job.AIMultiAccountInsufficient = 0, 0, 0
	job.AIQueued, job.AIRunning, job.AICompleted, job.AIFailed, job.AICached = 0, 0, 0, 0, 0
	for _, user := range users {
		if user.RulesDone || user.RuleError {
			job.Scanned++
			job.RulesChecked++
		}
		if user.RulesDone {
			job.Assessed++
			if !user.AISelected {
				job.AISkipped++
			}
		}
		if user.AIReviewed {
			job.AIAccounts++
		}
		if user.RuleHit {
			job.RuleHits++
		}
		if user.Banned {
			job.Banned++
		}
		if user.Excluded {
			job.AccountsExcluded++
		}
		if user.MultiAccountRelated {
			job.MultiAccountAccounts++
		}
		switch user.MultiAccountVerdict {
		case "suspected":
			job.AIMultiAccountSuspected++
		case "insufficient":
			job.AIMultiAccountInsufficient++
		}
	}
	recountRiskScanItems(job, items)
	job.Cursor = job.Scanned
}

func recountRiskScanItems(job *riskScanJob, items map[string]*riskScanAIItem) {
	job.AIQueued, job.AIRunning, job.AICompleted, job.AIFailed, job.AICached = 0, 0, 0, 0, 0
	for _, item := range items {
		switch item.State {
		case "completed":
			job.AICompleted++
		case "cached":
			job.AICached++
		case "failed":
			job.AIFailed++
		case "running":
			job.AIRunning++
		default:
			job.AIQueued++
		}
	}
}

func buildRiskScanItems(job *riskScanJob, users map[int64]*riskScanUserProgress, assessments map[int64]*riskAssessment, prepared *riskPreparedScanEvidence, items map[string]*riskScanAIItem) map[string]*riskScanAIItem {
	if items == nil {
		items = make(map[string]*riskScanAIItem)
	}
	assigned := make(map[int64]bool)
	for _, item := range items {
		for _, id := range item.UserIDs {
			assigned[id] = true
		}
	}
	add := func(ids []int64) {
		for offset := 0; offset < len(ids); {
			size := min(5, len(ids)-offset)
			for size > 1 {
				probe := riskAIReviewItem{ID: "scan-budget"}
				accounts := make([]riskAIAccountInput, 0, size)
				for _, id := range ids[offset : offset+size] {
					probe.Assessments = append(probe.Assessments, *assessments[id])
					accounts = append(accounts, riskAIBoundedAccount(*assessments[id]))
				}
				if _, err := riskAIBuildBatch(job.Config.AI, []riskAIPreparedItem{{item: probe, accounts: accounts}}); err == nil {
					break
				}
				size--
			}
			members := ids[offset : offset+size]
			fingerprints := make([]any, 0, len(members))
			item := &riskScanAIItem{State: "queued", UserIDs: append([]int64(nil), members...)}
			for _, id := range members {
				assigned[id] = true
				item.AssessmentIDs = append(item.AssessmentIDs, users[id].AssessmentID)
				fingerprints = append(fingerprints, []any{id, assessments[id].EvidenceFingerprint})
			}
			canonical, _ := json.Marshal([]any{fingerprints, ids})
			digest := sha256.Sum256(canonical)
			item.Fingerprint = hex.EncodeToString(digest[:])
			item.ID = item.Fingerprint[:24]
			items[item.ID] = item
			job.ItemIDs = append(job.ItemIDs, item.ID)
			offset += size
		}
	}
	if job.Mode == "matrix" {
		members := make([]int64, 0)
		for _, id := range job.UserIDs {
			if user := users[id]; user != nil && user.RulesDone && user.AISelected && !assigned[id] {
				members = append(members, id)
			}
		}
		add(members)
	} else {
		for _, group := range prepared.Groups {
			members := make([]int64, 0, len(group))
			for _, id := range group {
				if user := users[id]; user != nil && user.RulesDone && user.AISelected && !assigned[id] {
					members = append(members, id)
				}
			}
			if len(members) > 1 {
				add(members)
			}
		}
		for _, id := range job.UserIDs {
			if user := users[id]; user != nil && user.RulesDone && user.AISelected && !assigned[id] {
				add([]int64{id})
			}
		}
	}
	return items
}

func riskScanApplyAI(assessment *riskAssessment, user *riskScanUserProgress, result riskAIResult) {
	assessment.AI = result
	user.MultiAccountVerdict = ""
	if result.Status == "assessed" && result.RiskLevel != "unknown" &&
		result.MultiAccount != nil && riskAICachedMultiAccountValid(result.MultiAccount, *assessment) {
		user.MultiAccountVerdict = result.MultiAccount.Verdict
	}
	assessment.AutoEligible, assessment.ProposedAction = user.RuleAutoEligible, user.RuleAction
	if user.MultiAccountVerdict == "suspected" && assessment.ProposedAction == "observe" {
		assessment.ProposedAction = "review"
	}
	if result.Status != "assessed" || result.RiskLevel == "unknown" {
		assessment.AutoEligible = false
		if assessment.ProposedAction == "ban" {
			assessment.ProposedAction = "review"
		}
		assessment.DataNotes = append(assessment.DataNotes, "AI did not return a usable review; automatic execution is blocked for this assessment.")
	}
	if assessment.Whitelisted || assessment.Review != nil && assessment.Review.Status == "false_positive" {
		assessment.AutoEligible = false
	}
	riskFinalizeDisposition(assessment)
}

func (s *dashboardService) runRiskScanJob(parent context.Context, id string) (resultErr error) {
	store, owner := s.riskModule(), riskID("worker")
	acquired, err := store.acquire(parent, "scan", owner, 180)
	if err != nil || !acquired {
		return err
	}
	defer store.release(context.Background(), "scan", owner)
	acquired, err = store.acquire(parent, "scanjob:"+id, owner, 180)
	if err != nil || !acquired {
		return err
	}
	defer store.release(context.Background(), "scanjob:"+id, owner)
	job := riskScanJob{Config: defaultRiskConfig()}
	found, err := store.get(parent, "job:"+id, &job)
	if err != nil || !found {
		return err
	}
	if job.State == "complete" || job.State == "cancelled" || job.State == "stale" || job.State == "failed" {
		return nil
	}
	if job.Mode == "" {
		job.Mode, job.Phase = "incremental", "rules"
		job.WindowStart, job.ReadFloor = max(s.logReadStart(), job.WindowEnd-job.Config.WindowSeconds), s.logReadStart()
	}
	ctx, cancel := context.WithCancelCause(parent)
	s.riskScans.mu.Lock()
	if s.riskScans.running == nil {
		s.riskScans.running = make(map[string]context.CancelCauseFunc)
	}
	s.riskScans.running[id] = cancel
	s.riskScans.mu.Unlock()
	stopped := make(chan struct{})
	go s.watchRiskScan(ctx, cancel, job, owner, stopped)
	users, items := make(map[int64]*riskScanUserProgress), make(map[string]*riskScanAIItem)
	assessments := make(map[int64]*riskAssessment)
	// The independent cancellation record cannot be overwritten by a late job save.
	defer func() {
		cause := context.Cause(ctx)
		cancel(context.Canceled)
		<-stopped
		s.riskScans.mu.Lock()
		delete(s.riskScans.running, id)
		s.riskScans.mu.Unlock()
		job.ElapsedMillis += max(0, time.Now().UnixMilli()-job.RunStartedMillis)
		job.RunStartedMillis = 0
		if resultErr != nil {
			switch {
			case errors.Is(cause, errRiskScanCancelled), errors.Is(resultErr, errRiskScanCancelled):
				job.State = "cancelled"
				resultErr = nil
			case errors.Is(cause, errRiskScanStale), errors.Is(resultErr, errRiskScanStale):
				job.State = "stale"
				resultErr = nil
			case errors.Is(resultErr, context.Canceled), errors.Is(resultErr, context.DeadlineExceeded):
				job.State = "pending"
			default:
				job.State = "failed"
				if len(job.Errors) < 100 {
					job.Errors = append(job.Errors, "scan stopped; unfinished items require retry")
				}
			}
		}
		if job.State != "running" {
			for _, item := range items {
				if item.State == "running" {
					job.UsageUnknown = true
					item.State = "queued"
				}
			}
		}
		if len(users) == len(job.UserIDs) {
			recountRiskScan(&job, users, items)
		}
		job.UpdatedAt = store.now().Unix()
		persistCtx, stop := context.WithTimeout(context.Background(), queryTimeout)
		defer stop()
		records := map[string]any{"job:" + job.ID: job}
		for _, item := range items {
			records[riskScanItemKey(job.ID, item.ID)] = item
		}
		if saveErr := store.putMany(persistCtx, records); saveErr != nil && resultErr == nil {
			resultErr = saveErr
		}
		if job.State == "complete" || job.State == "failed" {
			s.notifyRiskEvent(persistCtx, scanRiskNotification(job))
			s.notifyRiskIncident(persistCtx, "risk_scan", job.State == "complete" && len(job.Errors) == 0, job.ID, false)
		}
	}()
	job.State, job.RunStartedMillis, job.UpdatedAt = "running", time.Now().UnixMilli(), store.now().Unix()
	if err := s.riskScanCurrent(ctx, job); err != nil {
		return err
	}
	if err := store.put(ctx, "job:"+job.ID, job); err != nil {
		return err
	}
	freshRules := job.Scanned == 0 && job.Cursor == 0 && len(job.ItemIDs) == 0
	for _, userID := range job.UserIDs {
		user := &riskScanUserProgress{UserID: userID, AssessmentID: riskScanAssessmentID(job.ID, userID)}
		if !freshRules {
			if _, err := store.get(ctx, riskScanUserKey(job.ID, userID), user); err != nil {
				return err
			}
		}
		users[userID] = user
		if user.RulesDone {
			assessment := &riskAssessment{}
			if found, err := store.get(ctx, "assessment:"+user.AssessmentID, assessment); err != nil {
				return err
			} else if !found {
				return errors.New("persisted scan assessment is unavailable")
			}
			assessments[userID] = assessment
			user.AIReviewed = assessment.AI.Status == "assessed" && assessment.AI.RiskLevel != "unknown"
		}
	}
	for _, itemID := range job.ItemIDs {
		item := &riskScanAIItem{}
		if found, err := store.get(ctx, riskScanItemKey(job.ID, itemID), item); err != nil {
			return err
		} else if !found {
			return errors.New("persisted AI item is unavailable")
		}
		if item.State == "running" {
			item.State = "queued"
		}
		items[itemID] = item
	}
	recountRiskScan(&job, users, items)
	readStart := job.WindowStart - 30*86400 - job.Config.WindowSeconds
	if job.Config.MultiAccountEnabled {
		multiStart, _ := s.riskMultiAccountWindow(job.Config, job.WindowEnd)
		readStart = min(readStart, multiStart)
	}
	events, err := s.riskEvents(ctx, readStart, job.WindowEnd)
	if err != nil {
		return err
	}
	metadata, err := s.network.Metadata(ctx)
	if err != nil {
		return err
	}
	snapshot := newRiskEventSnapshot(events, metadata)
	prepared, err := s.prepareRiskScanEvidence(ctx, job.Config, job.UserIDs, job.WindowEnd, snapshot)
	if err != nil {
		return err
	}
	for userID, assessment := range assessments {
		if !users[userID].ActionDone {
			actionDigest := sha256.Sum256([]byte(job.ID + ":" + strconv.FormatInt(userID, 10)))
			var action riskAction
			found, err := store.get(ctx, "action:"+hex.EncodeToString(actionDigest[:]), &action)
			if err != nil {
				return err
			}
			if found && action.Action == "ban" && action.Operator == "risk-scan" && action.AssessmentID == assessment.ID &&
				action.State == "verified" && action.OwnsTransition && sameRiskUserState(action.After, prepared.Users[userID]) {
				users[userID].ActionDone, users[userID].ActionError, users[userID].Banned = true, false, true
				assessment.ActionID, assessment.ActionError = action.ID, ""
				if err := s.saveRiskAssessmentWithReview(ctx, assessment, map[string]any{riskScanUserKey(job.ID, userID): users[userID]}); err != nil {
					return err
				}
			}
		}
		if !users[userID].ActionDone && assessment.EvidenceFingerprint != "" &&
			assessment.EvidenceFingerprint != prepared.Fingerprints[userID] {
			return errRiskScanStale
		}
	}
	for _, userID := range job.UserIDs {
		if err := ctx.Err(); err != nil {
			return err
		}
		user := users[userID]
		if user.RulesDone || user.RuleError {
			continue
		}
		assessment, assessmentErr := s.riskRuleAssessment(ctx, userID, job.Config, user.AssessmentID, job.WindowEnd, snapshot, prepared)
		if assessmentErr == nil && job.Mode == "matrix" {
			riskPrioritizeMatrixEvidence(&assessment, job.UserIDs, prepared)
		}
		if assessmentErr != nil && !job.ExplicitSelection && riskScanMissingAccount(assessmentErr) {
			user.Excluded = true
			assessmentErr = nil
			assessment = riskAssessment{
				ID: user.AssessmentID, UserID: userID, WindowStart: job.WindowStart, WindowEnd: job.WindowEnd,
				CreatedAt: store.now().Unix(), RuleVersion: job.Config.Version, DetectionRevision: riskDetectionRevision,
				Level: "unknown", ProposedAction: "observe", Whitelisted: true, DryRun: true,
				AI: riskAIResult{Status: "skipped"}, Findings: []riskFinding{},
				DataNotes: []string{"This account no longer exists or is not visible in the current account directory. It was excluded from automatic scanning; no safety conclusion was made."},
			}
		}
		records := make(map[string]any)
		if assessmentErr != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			user.RuleError = true
			if len(job.Errors) < 100 {
				job.Errors = append(job.Errors, fmt.Sprintf("user %d: assessment unavailable", userID))
			}
		} else {
			user.RulesDone, user.RuleHit = true, len(assessment.Findings) > 0
			user.MultiAccountRelated = len(assessment.MultiAccountEvidence) > 0
			user.RuleAutoEligible, user.RuleAction = assessment.AutoEligible, assessment.ProposedAction
			user.AISelected = riskScanSelectAI(job.Mode, job.Config, assessment)
			user.ActionDone = !user.AISelected && (job.Mode == "rules" || !job.Config.AutoExecute ||
				job.Config.DryRun || !assessment.AutoEligible || assessment.Whitelisted)
			if user.AISelected {
				assessment.AI = riskAIResult{Status: "pending"}
				assessment.AutoEligible = false
				if assessment.ProposedAction == "ban" {
					assessment.ProposedAction = "review"
				}
			} else if job.Mode == "rules" {
				assessment.AI = riskAIResult{Status: "rules_only"}
			} else if job.Config.AI.Enabled {
				assessment.AI = riskAIResult{Status: "skipped"}
			}
			assessments[userID] = &assessment
			records["assessment:"+assessment.ID] = assessment
		}
		job.Scanned++
		job.RulesChecked++
		job.Cursor = job.Scanned
		if user.RulesDone {
			job.Assessed++
			if user.RuleHit {
				job.RuleHits++
			}
			if !user.AISelected {
				job.AISkipped++
			}
			if user.Excluded {
				job.AccountsExcluded++
			}
			if user.MultiAccountRelated {
				job.MultiAccountAccounts++
			}
		}
		job.UpdatedAt = store.now().Unix()
		records[riskScanUserKey(job.ID, userID)], records["job:"+job.ID] = user, job
		if err := store.putMany(ctx, records); err != nil {
			return err
		}
		if assessmentErr == nil && !user.AISelected {
			s.notifyRiskAssessment(ctx, assessment)
		}
	}
	if err := s.riskScanCurrent(ctx, job); err != nil {
		return err
	}
	items = buildRiskScanItems(&job, users, assessments, prepared, items)
	job.Phase = "ai"
	recountRiskScanItems(&job, items)
	records := map[string]any{"job:" + job.ID: job}
	pending := make([]riskAIReviewItem, 0)
	for _, itemID := range job.ItemIDs {
		item := items[itemID]
		records[riskScanItemKey(job.ID, itemID)] = item
		if item.State == "completed" || item.State == "cached" || item.State == "failed" {
			continue
		}
		review := riskAIReviewItem{ID: item.ID, Fingerprint: item.Fingerprint}
		for _, userID := range item.UserIDs {
			assessment := assessments[userID]
			if assessment.AI.Status != "assessed" || assessment.AI.RiskLevel == "unknown" {
				review.Assessments = append(review.Assessments, *assessment)
			}
		}
		if len(review.Assessments) == 0 {
			item.State = "completed"
			continue
		}
		pending = append(pending, review)
	}
	if err := store.putMany(ctx, records); err != nil {
		return err
	}
	if len(pending) > 0 {
		if err := s.executeRiskAIReviews(ctx, job.Config, pending, func(progress riskAIReviewProgress) error {
			if err := s.riskScanCurrent(ctx, job); err != nil {
				cancel(err)
				return err
			}
			item := items[progress.ItemID]
			if item == nil {
				return errors.New("unknown AI progress item")
			}
			resultUsers := make([]int64, 0, len(progress.Results))
			for userID := range progress.Results {
				resultUsers = append(resultUsers, userID)
			}
			sort.Slice(resultUsers, func(i, j int) bool { return resultUsers[i] < resultUsers[j] })
			for _, userID := range resultUsers {
				release, err := s.acquireRiskAssessmentLease(ctx, userID)
				if err != nil {
					return err
				}
				defer release()
			}
			job.AIRequests += progress.Requests
			if progress.UsageReported && (progress.InputTokens == nil || progress.OutputTokens == nil) {
				job.UsageUnknown = true
			}
			if progress.InputTokens != nil {
				if job.InputTokens == nil {
					job.InputTokens = new(int64)
				}
				*job.InputTokens += *progress.InputTokens
			}
			if progress.OutputTokens != nil {
				if job.OutputTokens == nil {
					job.OutputTokens = new(int64)
				}
				*job.OutputTokens += *progress.OutputTokens
			}
			item.State = progress.State
			if (progress.State == "completed" || progress.State == "failed") && progress.DurationMillis > 0 {
				job.AIReviewMillis += progress.DurationMillis
				job.AIReviewsMeasured++
			}
			updates := make(map[string]any)
			for userID, result := range progress.Results {
				assessment := assessments[userID]
				if assessment == nil {
					return errors.New("AI result does not belong to this scan")
				}
				review, err := store.userReview(ctx, userID)
				if err != nil {
					return err
				}
				beforeID, afterID := "", ""
				if assessment.LatestReview != nil {
					beforeID = assessment.LatestReview.ID
				}
				if review != nil {
					afterID = review.ID
				}
				if beforeID != afterID {
					cancel(errRiskScanStale)
					return errRiskScanStale
				}
				riskScanApplyAI(assessment, users[userID], result)
				assessment.AIFromCache = progress.State == "cached"
				wasReviewed := users[userID].AIReviewed
				users[userID].AIReviewed = result.Status == "assessed" && result.RiskLevel != "unknown"
				if users[userID].AIReviewed && !wasReviewed {
					job.AIAccounts++
				}
				updates[riskScanUserKey(job.ID, userID)] = users[userID]
				updates["assessment:"+assessment.ID] = assessment
			}
			recountRiskScan(&job, users, items)
			job.UpdatedAt = store.now().Unix()
			updates["job:"+job.ID], updates[riskScanItemKey(job.ID, item.ID)] = job, item
			if err := store.putMany(ctx, updates); err != nil {
				return err
			}
			for userID := range progress.Results {
				s.notifyRiskAssessment(ctx, *assessments[userID])
			}
			return nil
		}); err != nil {
			return err
		}
	}
	job.Phase = "actions"
	if err := s.riskScanCurrent(ctx, job); err != nil {
		return err
	}
	for _, userID := range job.UserIDs {
		user, assessment := users[userID], assessments[userID]
		if !user.RulesDone || user.ActionDone || assessment == nil {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if job.Mode != "rules" && job.Config.AutoExecute && !job.Config.DryRun && assessment.AutoEligible && !assessment.Whitelisted {
			if err := s.riskScanCurrent(ctx, job); err != nil {
				return err
			}
			evidenceIDs := make([]string, 0, len(assessment.Findings))
			for _, finding := range assessment.Findings {
				evidenceIDs = append(evidenceIDs, finding.ID)
			}
			actionCtx := context.WithValue(ctx, riskEvidenceKey{}, riskActionEvidence{
				AssessmentID: assessment.ID, RuleVersion: assessment.RuleVersion, DetectionRevision: assessment.DetectionRevision, EvidenceIDs: evidenceIDs,
			})
			action, actionErr := s.performRiskUserAction(actionCtx, userID, "ban",
				"Configured deterministic rule: token_fanout_with_burst; assessment "+assessment.ID, "risk-scan",
				job.ID+":"+strconv.FormatInt(userID, 10),
				"自动扫描批次 "+job.ID+"；规则版本 "+strconv.FormatInt(assessment.RuleVersion, 10)+"；命中 token_fanout_with_burst。")
			if actionErr != nil {
				user.ActionError = true
				assessment.ActionError = "action did not complete; inspect action records"
				if len(job.Errors) < 100 {
					job.Errors = append(job.Errors, fmt.Sprintf("user %d: action requires review", userID))
				}
			} else {
				user.ActionError, user.ActionDone = false, true
				assessment.ActionError = ""
				if saved, ok := action["action"].(riskAction); ok {
					assessment.ActionID = saved.ID
					user.Banned = saved.OwnsTransition && saved.State == "verified"
				}
			}
		} else {
			user.ActionDone = true
		}
		if user.Banned {
			job.Banned++
		}
		if err := s.saveRiskAssessmentWithReview(ctx, assessment, map[string]any{"job:" + job.ID: job,
			riskScanUserKey(job.ID, userID): user}); err != nil {
			return err
		}
	}
	job.State, job.Phase = "complete", "complete"
	for _, user := range users {
		if user.RuleError || user.ActionError {
			job.State = "failed"
		}
	}
	if job.AIFailed > 0 {
		job.State = "failed"
		if len(job.Errors) < 100 {
			job.Errors = append(job.Errors, fmt.Sprintf("%d AI review items failed; successful accounts are preserved", job.AIFailed))
		}
	}
	return nil
}

func (s *dashboardService) riskCancelScanHTTP(c *gin.Context) {
	ctx, id := c.Request.Context(), c.Param("id")
	job := riskScanJob{Config: defaultRiskConfig()}
	found, err := s.riskModule().get(ctx, "job:"+id, &job)
	if err != nil {
		riskHTTPError(c, err)
		return
	}
	if !found {
		riskHTTPError(c, riskFailure(http.StatusNotFound, "scan job was not found"))
		return
	}
	if job.State == "complete" || job.State == "failed" || job.State == "stale" || job.State == "cancelled" {
		c.JSON(http.StatusOK, gin.H{"success": true, "data": publicRiskJob(job)})
		return
	}
	if err := s.riskModule().put(ctx, "scancancel:"+id, riskScanCancel{RequestedAt: s.riskModule().now().Unix()}); err != nil {
		riskHTTPError(c, err)
		return
	}
	s.riskScans.mu.Lock()
	if cancel := s.riskScans.running[id]; cancel != nil {
		cancel(errRiskScanCancelled)
		job.State = "cancelling"
	} else {
		job.State = "cancelled"
	}
	s.riskScans.mu.Unlock()
	c.JSON(http.StatusOK, gin.H{"success": true, "data": publicRiskJob(job)})
}

func (s *dashboardService) riskRetryScanHTTP(c *gin.Context) {
	ctx, id, owner := c.Request.Context(), c.Param("id"), riskID("retry")
	store := s.riskModule()
	acquired, err := store.acquire(ctx, "scanjob:"+id, owner, 30)
	if err != nil || !acquired {
		if err == nil {
			err = riskFailure(http.StatusConflict, "scan is still running")
		}
		riskHTTPError(c, err)
		return
	}
	defer store.release(context.Background(), "scanjob:"+id, owner)
	job := riskScanJob{Config: defaultRiskConfig()}
	found, err := store.get(ctx, "job:"+id, &job)
	if err != nil {
		riskHTTPError(c, err)
		return
	}
	if !found {
		riskHTTPError(c, riskFailure(http.StatusNotFound, "scan job was not found"))
		return
	}
	var signal riskScanCancel
	if _, err := store.get(ctx, "scancancel:"+id, &signal); err != nil {
		riskHTTPError(c, err)
		return
	}
	if job.State == "pending" && signal.RequestedAt > 0 {
		job.State = "cancelled"
	}
	if job.State != "failed" && job.State != "cancelled" {
		riskHTTPError(c, riskFailure(http.StatusConflict, "only failed or cancelled scans can resume unfinished items"))
		return
	}
	current, err := store.config(ctx)
	if err != nil {
		riskHTTPError(c, err)
		return
	}
	if current.Version != job.Config.Version || job.ReadFloor != s.logReadStart() {
		riskHTTPError(c, riskFailure(http.StatusConflict, "scan policy changed; start a new scan"))
		return
	}
	records := make(map[string]any)
	for _, itemID := range job.ItemIDs {
		var item riskScanAIItem
		found, err := store.get(ctx, riskScanItemKey(id, itemID), &item)
		if err != nil || !found {
			riskHTTPError(c, riskFailure(http.StatusServiceUnavailable, "scan item is unavailable"))
			return
		}
		if item.State != "completed" && item.State != "cached" {
			item.State = "queued"
			records[riskScanItemKey(id, itemID)] = item
			for _, userID := range item.UserIDs {
				var user riskScanUserProgress
				if _, err := store.get(ctx, riskScanUserKey(id, userID), &user); err != nil {
					riskHTTPError(c, err)
					return
				}
				var assessment riskAssessment
				if _, err := store.get(ctx, "assessment:"+user.AssessmentID, &assessment); err != nil {
					riskHTTPError(c, err)
					return
				}
				if assessment.AI.Status != "assessed" || assessment.AI.RiskLevel == "unknown" {
					user.ActionDone = false
					records[riskScanUserKey(id, userID)] = user
				}
			}
		}
	}
	for _, userID := range job.UserIDs {
		var user riskScanUserProgress
		if found, err := store.get(ctx, riskScanUserKey(id, userID), &user); err != nil {
			riskHTTPError(c, err)
			return
		} else if found && user.RuleError {
			user.RuleError = false
			records[riskScanUserKey(id, userID)] = user
		}
	}
	job.State, job.Errors, job.UpdatedAt = "pending", []string{}, store.now().Unix()
	records["job:"+id], records["scancancel:"+id] = job, riskScanCancel{}
	if err := store.putMany(ctx, records); err != nil {
		riskHTTPError(c, err)
		return
	}
	c.JSON(http.StatusAccepted, gin.H{"success": true, "data": publicRiskJob(job)})
}
