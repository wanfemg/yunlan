package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func matrixTestUsers(ids ...int64) []managedUserRecord {
	users := make([]managedUserRecord, 0, len(ids))
	for _, id := range ids {
		users = append(users, managedUserRecord{ID: id, Username: fmt.Sprintf("account%d", id), Group: "default"})
	}
	return users
}

func matrixTestEvent(id, source string, user int64, at int64, ip string, token int64) networkEvent {
	return networkEvent{ID: id, Source: source, UserID: user, OccurredAt: at, IP: ip, TokenID: token,
		Result: "success", UserAgent: "same-UA-without-stable-identity",
		Metadata: map[string]string{"ip_source": "newapi_native_login_audit"}}
}

func TestAccountMatrixNativeLoginIPWithoutBrowserID(t *testing.T) {
	events := []networkEvent{
		matrixTestEvent("native-a", networkSourceLogin, 1, 100, "8.8.8.8", 0),
		matrixTestEvent("native-b", networkSourceLogin, 2, 101, "::ffff:8.8.8.8", 0),
	}
	data := buildRiskAccountMatrix(matrixTestUsers(1, 2), events, 90, 110)
	if len(data.Groups) != 1 || data.Coverage.NativeLoginEvents != 2 || data.Coverage.BrowserEvents != 0 {
		t.Fatalf("native events failed to form a usable group: %+v", data)
	}
	group := data.Groups[0]
	if group.Strength != "low" || group.Level != "review" || group.TotalEvents != 2 ||
		len(group.Evidence) != 1 || group.Evidence[0].Type != "shared_login_ip" ||
		group.Evidence[0].Key != "8.8.8.8" || group.FirstSeen != 100 || group.LastSeen != 101 {
		t.Fatalf("native login evidence confidence/window incorrect: %+v", group)
	}
	for _, member := range group.Members {
		if len(member.Browsers) != 0 || len(member.Tokens) != 0 || member.LoginEvents != 1 {
			t.Fatalf("UA became browser identity or call evidence: %+v", member)
		}
	}
}

func TestAccountMatrixMergesIdenticalUsersAndDeduplicatesEventsAcrossEvidence(t *testing.T) {
	events := []networkEvent{
		matrixTestEvent("call-a", networkSourceCall, 1, 100, "8.8.8.8", 9),
		matrixTestEvent("call-b", networkSourceCall, 2, 101, "8.8.8.8", 9),
		matrixTestEvent("login-a", networkSourceLogin, 1, 102, "1.1.1.1", 0),
		matrixTestEvent("login-b", networkSourceLogin, 2, 103, "1.1.1.1", 0),
	}
	events = append(events, events[0])
	data := buildRiskAccountMatrix(matrixTestUsers(1, 2), events, 90, 110)
	if len(data.Groups) != 1 || len(data.Groups[0].Evidence) != 3 || data.Groups[0].TotalEvents != 4 ||
		data.Groups[0].CallEvents != 2 || data.Groups[0].LoginEvents != 2 || data.Groups[0].Strength != "high" {
		t.Fatalf("merged evidence/counts incorrect: %+v", data.Groups)
	}
	reversed := append([]networkEvent(nil), events...)
	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	repeat := buildRiskAccountMatrix(matrixTestUsers(1, 2), reversed, 90, 110)
	if !reflect.DeepEqual(data, repeat) {
		t.Fatalf("matrix depends on source iteration order: %+v / %+v", data, repeat)
	}
}

func TestAccountMatrixOverlappingGroupsDoNotCreateUnobservedTransitiveLinks(t *testing.T) {
	events := []networkEvent{
		matrixTestEvent("token-1", networkSourceCall, 1, 100, "8.8.8.1", 9),
		matrixTestEvent("token-2", networkSourceCall, 2, 101, "8.8.8.2", 9),
		matrixTestEvent("ip-2", networkSourceLogin, 2, 102, "1.1.1.1", 0),
		matrixTestEvent("ip-3", networkSourceLogin, 3, 103, "1.1.1.1", 0),
	}
	data := buildRiskAccountMatrix(matrixTestUsers(1, 2, 3), events, 90, 110)
	if len(data.Groups) != 2 || data.LinkedUsers != 3 {
		t.Fatalf("direct relation sets were lost: %+v", data)
	}
	for _, group := range data.Groups {
		if group.TotalUsers != 2 {
			t.Fatalf("unobserved transitive relationship invented: %+v", group)
		}
	}
}

func TestAccountMatrixExcludesFailuresRemovedSourcePrivateAndUnknownIdentity(t *testing.T) {
	events := []networkEvent{
		matrixTestEvent("private-1", networkSourceLogin, 1, 100, "10.0.0.1", 0),
		matrixTestEvent("private-2", networkSourceLogin, 2, 101, "10.0.0.1", 0),
		matrixTestEvent("ua-1", networkSourceLogin, 1, 102, "8.8.8.1", 0),
		matrixTestEvent("ua-2", networkSourceLogin, 2, 103, "8.8.8.2", 0),
		matrixTestEvent("old", networkSourceLogin, 1, 80, "1.1.1.1", 0),
		matrixTestEvent("unknown", networkSourceLogin, 99, 103, "8.8.8.1", 0),
		matrixTestEvent("removed", "registration", 2, 103, "8.8.8.1", 0),
	}
	failure := matrixTestEvent("failure", networkSourceLogin, 2, 103, "8.8.8.1", 0)
	failure.Result = "failure"
	events = append(events, failure)
	data := buildRiskAccountMatrix(matrixTestUsers(1, 2), events, 90, 110)
	if len(data.Groups) != 0 || data.Coverage.LoginEvents != 4 ||
		data.Coverage.UnknownUserEvents != 1 || data.Coverage.NonPublicIPEvents != 2 {
		t.Fatalf("unsupported or weak identities created groups: %+v", data)
	}
}

func TestAccountMatrixFiltersApplyBeforePaginationAndTruncation(t *testing.T) {
	users := matrixTestUsers(1, 2, 3, 4)
	users[3].Username = "SearchableAccount"
	events := []networkEvent{
		matrixTestEvent("a1", networkSourceCall, 1, 100, "8.8.8.1", 1),
		matrixTestEvent("a2", networkSourceCall, 2, 101, "8.8.8.2", 1),
		matrixTestEvent("b1", networkSourceLogin, 3, 102, "1.1.1.1", 0),
		matrixTestEvent("b2", networkSourceLogin, 4, 103, "1.1.1.1", 0),
	}
	data := buildRiskAccountMatrix(users, events, 90, 110)
	first := filterRiskAccountMatrix(data, riskAccountMatrixOptions{MinUsers: 2, Limit: 1})
	second := filterRiskAccountMatrix(data, riskAccountMatrixOptions{MinUsers: 2, Limit: 1, Offset: 1})
	if first.TotalGroups != 2 || !first.HasMore || second.HasMore || first.Groups[0].ID == second.Groups[0].ID {
		t.Fatalf("pagination lost totals or duplicated groups: %+v %+v", first, second)
	}
	found := filterRiskAccountMatrix(data, riskAccountMatrixOptions{
		Relation: "shared_login_ip", Strength: "low", Search: "searchable", MinUsers: 2, Limit: 1,
	})
	if found.TotalGroups != 1 || len(found.Groups) != 1 || found.Groups[0].Strength != "low" {
		t.Fatalf("server filters lost matching late group: %+v", found)
	}
	none := filterRiskAccountMatrix(data, riskAccountMatrixOptions{MinUsers: 3, Limit: 10})
	if none.TotalGroups != 0 || len(none.Groups) != 0 {
		t.Fatal("member count filter ignored")
	}
}

func TestAccountMatrixCapsDetailsWithoutMutatingUnfilteredEvidence(t *testing.T) {
	users := matrixTestUsers()
	events := []networkEvent{}
	for id := int64(1); id <= 105; id++ {
		users = append(users, managedUserRecord{ID: id, Username: fmt.Sprintf("account%d", id)})
		events = append(events, matrixTestEvent(fmt.Sprintf("shared-%d", id), networkSourceLogin, id, 100, "8.8.8.8", 0))
	}
	data := buildRiskAccountMatrix(users, events, 90, 110)
	filtered := filterRiskAccountMatrix(data, riskAccountMatrixOptions{MinUsers: 2, Limit: 10})
	if len(filtered.Groups) != 1 || filtered.Groups[0].TotalUsers != 105 || len(filtered.Groups[0].Members) != 100 ||
		!filtered.Groups[0].Truncated || len(data.Groups[0].Members) != 105 {
		t.Fatalf("detail cap changed source evidence: %+v", filtered)
	}
	lateUser := filterRiskAccountMatrix(data, riskAccountMatrixOptions{MinUsers: 2, Limit: 10, Search: "account105"})
	if len(lateUser.Groups) != 1 || lateUser.TotalGroups != 1 {
		t.Fatal("search was applied after the member cap")
	}
}

func TestAccountMatrixRequestValidatesPinnedRangeAndFilters(t *testing.T) {
	for _, query := range []string{
		"period=invalid", "start=90", "start=100&end=99", "start=0&end=1000",
		"strength=critical", "relation=user_agent", "min_users=1", "offset=-1", "limit=101",
	} {
		t.Run(query, func(t *testing.T) {
			context, _ := gin.CreateTestContext(httptest.NewRecorder())
			context.Request = httptest.NewRequest(http.MethodGet, "/?"+query, nil)
			if _, err := riskAccountMatrixRequest(context, 200); err == nil {
				t.Fatal("invalid matrix query accepted")
			}
		})
	}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodGet, "/?start=90&end=110&relation=shared_login_ip&offset=10&limit=10", nil)
	options, err := riskAccountMatrixRequest(c, 200)
	if err != nil || options.Start != 90 || options.End != 110 || options.Offset != 10 {
		t.Fatalf("pinned window lost: %+v %v", options, err)
	}
}

func TestAccountMatrixGlobalFloorAndHTTPWindowStayAligned(t *testing.T) {
	s := riskTestService()
	s.config.LogReadStart = s.now().Unix() - 100
	users, err := s.managedUsers(context.Background(), 0)
	if err != nil || len(users) < 2 {
		t.Fatalf("demo account fixtures unavailable: %v", err)
	}
	s.network.mu.Lock()
	s.network.events = map[string]networkEvent{}
	for index, user := range users[:2] {
		for _, age := range []int64{200, 50} {
			event := matrixTestEvent(fmt.Sprintf("%d-%d", index, age), networkSourceLogin,
				user.ID, s.now().Unix()-age, "1.1.1.1", 0)
			s.network.events[networkEventKey(event)] = event
		}
	}
	s.network.mu.Unlock()
	data, err := s.riskAccountMatrixWithOptions(context.Background(), riskAccountMatrixOptions{
		Start: s.now().Unix() - 300, End: s.now().Unix() + 1, MinUsers: 2, Limit: 10,
	})
	if err != nil || data.WindowStart != s.config.LogReadStart || data.WindowEnd != s.now().Unix()+1 ||
		len(data.Groups) != 1 || data.Groups[0].TotalEvents != 2 {
		t.Fatalf("matrix exposed events before immutable floor: %+v %v", data, err)
	}
	raw := fmt.Sprintf("%+v", data.Groups)
	if strings.Contains(raw, "-200") {
		t.Fatal("historical evidence below floor remained")
	}
}
