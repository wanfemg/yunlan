package main

import "sort"

func riskPrioritizeMatrixEvidence(assessment *riskAssessment, selected []int64, prepared *riskPreparedScanEvidence) {
	if prepared == nil || prepared.multiAccountRelated == nil {
		return
	}
	groups := append([]*riskRelatedGroup(nil), prepared.multiAccountRelated.byUser[assessment.UserID]...)
	exact := func(group *riskRelatedGroup) bool {
		if len(group.memberIDs) != len(selected) {
			return false
		}
		for index, id := range selected {
			if id != group.memberIDs[index] {
				return false
			}
		}
		return true
	}
	sort.SliceStable(groups, func(i, j int) bool { return exact(groups[i]) && !exact(groups[j]) })
	index := &riskRelatedIndex{byUser: map[int64][]*riskRelatedGroup{assessment.UserID: groups}}
	assessment.MultiAccountEvidence, assessment.MultiAccountEvidenceTruncated =
		riskRelatedEvidenceForUser(index, assessment.UserID)
}

func riskAssessmentMultiAccountSuspected(assessment riskAssessment) bool {
	result := assessment.AI
	return result.Status == "assessed" && result.RiskLevel != "unknown" && result.MultiAccount != nil &&
		result.MultiAccount.Verdict == "suspected" && riskAICachedMultiAccountValid(result.MultiAccount, assessment)
}

func (s *dashboardService) riskMultiAccountWindow(config riskConfig, end int64) (int64, int64) {
	window := config.MultiAccountWindowSeconds
	if window == 0 {
		window = riskAccountMatrixDefaultWindow
	}
	return s.clampLogWindow(end-window, end)
}
