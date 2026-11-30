package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

func riskMatrixProvidedGroupEvidence(group riskAccountMatrixGroup, assessment riskAssessment) (bool, bool) {
	provided, cited := map[string]bool{}, map[string]bool{}
	for _, evidence := range assessment.MultiAccountEvidence {
		provided[riskAIMultiAccountEvidenceID(evidence)] = true
	}
	if assessment.AI.MultiAccount != nil {
		for _, id := range assessment.AI.MultiAccount.EvidenceIDs {
			cited[id] = true
		}
	}
	seen, referenced := false, false
	for _, evidence := range group.Evidence {
		digest := sha256.Sum256([]byte(evidence.Type + ":" + evidence.Key))
		id := riskAIMultiAccountEvidenceID(riskRelatedEvidence{Type: evidence.Type, Key: hex.EncodeToString(digest[:8])})
		seen = seen || provided[id]
		referenced = referenced || cited[id]
	}
	return seen, referenced
}

type riskMatrixAIReview struct {
	Status       string `json:"status"`
	Verdict      string `json:"verdict,omitempty"`
	Cached       bool   `json:"cached,omitempty"`
	AssessedAt   int64  `json:"assessed_at,omitempty"`
	Reason       string `json:"reason,omitempty"`
	AssessmentID string `json:"assessment_id,omitempty"`
}

type riskMatrixAISummary struct {
	Total        int `json:"total"`
	Reviewed     int `json:"reviewed"`
	Pending      int `json:"pending"`
	Failed       int `json:"failed"`
	Excluded     int `json:"excluded"`
	Suspected    int `json:"suspected"`
	Insufficient int `json:"insufficient"`
	NotSuspected int `json:"not_suspected"`
	Cached       int `json:"cached"`
}

func (s *dashboardService) enrichRiskMatrixAIReviews(ctx context.Context, data *riskAccountMatrixData,
	users []managedUserRecord, events []networkEvent) error {
	if len(data.Groups) == 0 {
		return nil
	}
	store := s.riskModule()
	config, err := store.config(ctx)
	if err != nil {
		return err
	}
	now := store.now().Unix()
	records, truncated, err := store.recentRiskCandidateRecords(ctx, now-int64(riskCandidateLookback/time.Second), now, config)
	if err != nil {
		return err
	}
	if truncated {
		data.Warnings = append(data.Warnings, "复核历史达到读取上限；未匹配到当前证据的账号仍显示待复核。")
	}
	ids, selected := []int64{}, map[int64]bool{}
	for _, group := range data.Groups {
		for _, member := range group.Members {
			if id := member.User.ID; !selected[id] {
				selected[id] = true
				ids = append(ids, id)
			}
		}
	}
	reviews, err := store.scanUserReviews(ctx, ids)
	if err != nil {
		return err
	}
	assessments := make(map[int64]riskAssessment, len(ids))
	oldest := data.WindowStart
	for _, id := range ids {
		if record := records[id]; record.assessmentPayload != nil {
			var assessment riskAssessment
			if err := json.Unmarshal(record.assessmentPayload, &assessment); err != nil {
				return err
			}
			if assessment.RuleVersion != config.Version || assessment.DetectionRevision != riskDetectionRevision ||
				assessment.MultiAccountWindowSeconds < 60 || assessment.MultiAccountWindowSeconds > 90*86400 {
				continue
			}
			assessments[id] = assessment
			oldest = min(oldest, max(s.logReadStart(), data.WindowEnd-assessment.MultiAccountWindowSeconds))
		}
	}
	if oldest < data.WindowStart {
		events, err = s.riskEvents(ctx, oldest, data.WindowEnd)
		if err != nil {
			return err
		}
	}
	known := make(map[int64]bool, len(users))
	for _, user := range users {
		known[user.ID] = true
	}
	filtered := make([]networkEvent, 0, len(events))
	for _, event := range events {
		if known[event.UserID] {
			filtered = append(filtered, event)
		}
	}
	indexes, coverage := map[int64]*riskRelatedIndex{}, map[int64]bool{}
	statuses := make(map[int64]*riskMatrixAIReview, len(ids))
	for groupIndex := range data.Groups {
		group := &data.Groups[groupIndex]
		summary := &riskMatrixAISummary{Total: group.TotalUsers}
		for memberIndex := range group.Members {
			member := &group.Members[memberIndex]
			id := member.User.ID
			status := statuses[id]
			if status == nil {
				status = &riskMatrixAIReview{Status: "pending", Reason: "尚无覆盖当前关联证据的 AI 多号复核。"}
				assessment, found := assessments[id]
				switch {
				case member.User.Role >= 10 || member.User.Status != 1 || riskWhitelisted(config, id):
					status.Status, status.Reason = "excluded", "管理员、白名单或不可用账号已排除。"
				case !config.AI.Enabled || !config.MultiAccountEnabled:
					status.Status, status.Reason = "disabled", "自动多号复核未启用。"
				case found:
					window := assessment.MultiAccountWindowSeconds
					if indexes[window] == nil {
						start := max(s.logReadStart(), data.WindowEnd-window)
						indexes[window] = newRiskRelatedIndex(filtered, start, data.WindowEnd)
						coverage[window], err = s.network.historyCompleteFor(ctx, start)
						if err != nil {
							return err
						}
					}
					reviewConfig := config
					reviewConfig.MultiAccountWindowSeconds = window
					current := riskMultiAccountUserFingerprint(reviewConfig, indexes[window], id, s.logReadStart(), coverage[window])
					if current != "" && current == assessment.MultiAccountFingerprint && assessment.MultiAccountWindowEnd <= data.WindowEnd {
						status.AssessmentID, status.AssessedAt = assessment.ID, records[id].savedAt
						review := reviews[id]
						switch {
						case review != nil && review.Status == "false_positive" &&
							review.RuleVersion == config.Version && review.DetectionRevision == riskDetectionRevision &&
							(review.AssessmentID == assessment.ID || review.RulesFingerprint != "" && review.RulesFingerprint == assessment.RulesFingerprint):
							status.Status, status.Reason = "excluded", "当前证据已人工标记为误报。"
						case assessment.AI.Status == "assessed" && assessment.AI.RiskLevel != "unknown" &&
							assessment.AI.MultiAccount != nil && riskAICachedMultiAccountValid(assessment.AI.MultiAccount, assessment):
							status.Status, status.Verdict = "reviewed", assessment.AI.MultiAccount.Verdict
							status.Reason = assessment.AI.MultiAccount.Reason
							status.Cached = assessment.AIFromCache
						case assessment.AI.Status == "invalid" || assessment.AI.Status == "unavailable" ||
							assessment.AI.Status == "unconfigured" || assessment.AI.Status == "assessed" && assessment.AI.RiskLevel == "unknown":
							status.Status, status.Reason = "failed", "AI 未返回有效的多号复核结果。"
						}
					}
				}
				statuses[id] = status
			}
			// An account may have a current review for a different direct group.
			// The displayed group's events must also fall inside that review.
			member.AIReview = status
			if status.Status == "reviewed" {
				assessment := assessments[id]
				provided, cited := riskMatrixProvidedGroupEvidence(*group, assessment)
				if group.FirstSeen < assessment.MultiAccountWindowStart || group.LastSeen >= assessment.MultiAccountWindowEnd {
					member.AIReview = &riskMatrixAIReview{Status: "pending", Reason: "所选关系超出已复核范围，可对该组发起复核。"}
				} else if !provided {
					member.AIReview = &riskMatrixAIReview{Status: "pending", Reason: "该组未包含在上次 AI 复核的证据摘要中，可对该组单独复核。"}
				} else if status.Verdict == "suspected" && !cited {
					member.AIReview = &riskMatrixAIReview{
						Status: "reviewed", Cached: status.Cached, AssessedAt: status.AssessedAt, AssessmentID: status.AssessmentID,
						Reason: "本账号的疑似结论引用其他关联组，当前组暂无独立多号结论。",
					}
				}
			}
			review := member.AIReview
			switch review.Status {
			case "reviewed":
				summary.Reviewed++
				switch review.Verdict {
				case "suspected":
					summary.Suspected++
				case "insufficient":
					summary.Insufficient++
				case "not_suspected":
					summary.NotSuspected++
				}
				if review.Cached {
					summary.Cached++
				}
			case "excluded":
				summary.Excluded++
			case "failed":
				summary.Failed++
			default:
				summary.Pending++
			}
		}
		group.AIReview = summary
	}
	return nil
}
