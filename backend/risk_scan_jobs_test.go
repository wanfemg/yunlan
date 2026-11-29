package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func riskScanTestHTTP(t *testing.T, service *dashboardService, method, path string, body any, status int) json.RawMessage {
	t.Helper()
	gin.SetMode(gin.TestMode)
	router := gin.New()
	registerRiskControlRoutes(router, service, "scan-test")
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(method, path, strings.NewReader(string(data)))
	request.Header.Set("Authorization", "Bearer scan-test")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != status {
		t.Fatalf("%s %s: status %d want %d: %s", method, path, response.Code, status, response.Body.String())
	}
	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	return envelope.Data
}

func TestRiskScanThousandLowAccountsNeverReachAI(t *testing.T) {
	service := riskTestService()
	var requests atomic.Int64
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		fmt.Fprint(w, `{"choices":[{"message":{"content":"{\"risk_level\":\"low\",\"confidence\":0.9,\"evidence_ids\":[],\"reason\":\"No supplied findings\",\"recommendation\":\"observe\"}"}}]}`)
	}))
	defer provider.Close()
	config := defaultRiskConfig()
	config.AI.Enabled, config.AI.BaseURL, config.AI.APIKey, config.AI.Model = true, provider.URL, "fixture-key", "fixture-model"
	service.risk.readUser = func(_ context.Context, id int64) (riskUserState, error) {
		return riskUserState{ID: id, Status: 1, Role: 1}, nil
	}
	if err := service.risk.put(t.Context(), "config", config); err != nil {
		t.Fatal(err)
	}
	ids := make([]int64, 1000)
	for index := range ids {
		ids[index] = int64(index + 101)
	}
	var job riskScanJob
	if err := json.Unmarshal(riskScanTestHTTP(t, service, http.MethodPost, "/api/risk/scan",
		map[string]any{"user_ids": ids}, http.StatusAccepted), &job); err != nil {
		t.Fatal(err)
	}
	if err := service.runRiskJob(t.Context(), job.ID); err != nil {
		t.Fatal(err)
	}
	if count := requests.Load(); count != 0 {
		t.Fatalf("low accounts reached AI: actual requests=%d, want 0 for %d rule-only results", count, len(ids))
	}
	var history struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(riskScanTestHTTP(t, service, http.MethodGet, "/api/risk/jobs", nil, http.StatusOK), &history); err != nil {
		t.Fatal(err)
	}
	if len(history.Items) != 1 || history.Items[0]["rules_checked"] != float64(1000) ||
		history.Items[0]["ai_skipped"] != float64(1000) || history.Items[0]["state"] != "complete" {
		t.Fatalf("rule-only outcome is not observable: %+v", history)
	}
}

func seedRiskScanAccounts(t *testing.T, service *dashboardService, count int) (riskConfig, []int64, *atomic.Int64) {
	t.Helper()
	config := defaultRiskConfig()
	config.MinRequests, config.MaxRequestsPerMinute, config.ConcurrentTokenIPs = 2, 3, 3
	config.AI.RequestsPerMinute, config.AI.BatchSize, config.AI.RetryLimit = 600, 1, 0
	var writes atomic.Int64
	service.risk.readUser = func(_ context.Context, id int64) (riskUserState, error) {
		return riskUserState{ID: id, Role: 1, Status: 1, AuthVersion: 1, AuthVersionKnown: true}, nil
	}
	service.risk.setUser = func(context.Context, int64, bool, string) error { writes.Add(1); return nil }
	service.config.NetworkHistoryComplete = true
	now := service.now().Unix()
	ids := make([]int64, count)
	for index := range ids {
		id := int64(index + 101)
		ids[index] = id
		for event := 0; event < 8+index; event++ {
			at := now - 30
			if event < 2 {
				at = now - 4000
			}
			if err := service.network.Add(t.Context(), networkEvent{
				ID: fmt.Sprintf("scan-%d-%d", id, event), Source: "api_call", UserID: id,
				TokenID: id, OccurredAt: at, IP: fmt.Sprintf("8.%d.1.%d", id, event%3+1), Result: "success",
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	return config, ids, &writes
}

func riskScanReadJob(t *testing.T, service *dashboardService, id string) riskScanJob {
	t.Helper()
	var job riskScanJob
	if found, err := service.risk.get(t.Context(), "job:"+id, &job); err != nil || !found {
		t.Fatalf("missing job %s: %v", id, err)
	}
	return job
}

func TestRiskScanRulesModeNeverCallsAIOrChangesUsers(t *testing.T) {
	service := riskTestService()
	config, ids, writes := seedRiskScanAccounts(t, service, 3)
	config.AutoExecute, config.DryRun = true, false
	var requests atomic.Int64
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer provider.Close()
	config.AI.Enabled, config.AI.BaseURL, config.AI.APIKey, config.AI.Model = true, provider.URL, "fixture-key", "fixture-model"
	if err := service.risk.put(t.Context(), "config", config); err != nil {
		t.Fatal(err)
	}
	var job riskScanJob
	_ = json.Unmarshal(riskScanTestHTTP(t, service, http.MethodPost, "/api/risk/scan",
		map[string]any{"mode": "rules", "user_ids": ids, "dry_run": false}, http.StatusAccepted), &job)
	if err := service.runRiskJob(t.Context(), job.ID); err != nil {
		t.Fatal(err)
	}
	job = riskScanReadJob(t, service, job.ID)
	if requests.Load() != 0 || writes.Load() != 0 || job.RuleHits != 3 || job.AISkipped != 3 || job.State != "complete" {
		t.Fatalf("rules-only mode executed external work: requests=%d writes=%d job=%+v", requests.Load(), writes.Load(), job)
	}
}

func TestRiskScanCancellationAbortsProviderAndPersistsIntent(t *testing.T) {
	service := riskTestService()
	config, ids, _ := seedRiskScanAccounts(t, service, 1)
	started, aborted, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		close(started)
		select {
		case <-r.Context().Done():
			close(aborted)
		case <-release:
		}
	}))
	defer provider.Close()
	defer close(release)
	config.AI.Enabled, config.AI.BaseURL, config.AI.APIKey, config.AI.Model = true, provider.URL, "fixture-key", "fixture-model"
	if err := service.risk.put(t.Context(), "config", config); err != nil {
		t.Fatal(err)
	}
	job, err := service.createRiskScan(t.Context(), config, ids)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- service.runRiskJob(t.Context(), job.ID) }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("AI request did not start")
	}
	inFlight := riskScanReadJob(t, service, job.ID)
	if inFlight.AIAccounts != 0 {
		t.Fatalf("queued account was shown as already reviewed: %+v", inFlight)
	}
	riskScanTestHTTP(t, service, http.MethodPost, "/api/risk/jobs/"+job.ID+"/cancel", nil, http.StatusOK)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancel returned but backend work kept running")
	}
	select {
	case <-aborted:
	case <-time.After(time.Second):
		t.Fatal("provider HTTP request was not cancelled")
	}
	job = riskScanReadJob(t, service, job.ID)
	if job.State != "cancelled" || job.AIRequests != 1 || job.AIRunning != 0 {
		t.Fatalf("cancel was not durable: %+v", job)
	}
	if err := service.runRiskJob(t.Context(), job.ID); err != nil {
		t.Fatal(err)
	}
}

func TestRiskScanRetryOnlyFailedAccountsAndReusesSuccessfulCache(t *testing.T) {
	service := riskTestService()
	config, ids, _ := seedRiskScanAccounts(t, service, 3)
	var mu sync.Mutex
	counts := map[int]int{}
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil || len(request.Messages) != 2 {
			t.Error("invalid local AI request")
			w.WriteHeader(400)
			return
		}
		var input struct {
			Features struct {
				Calls int `json:"calls"`
			} `json:"features"`
		}
		if err := json.Unmarshal([]byte(request.Messages[1].Content), &input); err != nil {
			t.Error(err)
		}
		mu.Lock()
		counts[input.Features.Calls]++
		first := counts[input.Features.Calls] == 1
		mu.Unlock()
		if input.Features.Calls == 8 && first {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		fmt.Fprint(w, `{"choices":[{"message":{"content":"{\"risk_level\":\"high\",\"confidence\":0.9,\"evidence_ids\":[\"token_fanout_with_burst\"],\"reason\":\"Supplied rate evidence\",\"recommendation\":\"review\"}"}}]}`)
	}))
	defer provider.Close()
	config.AI.Enabled, config.AI.BaseURL, config.AI.APIKey, config.AI.Model = true, provider.URL, "fixture-key", "fixture-model"
	if err := service.risk.put(t.Context(), "config", config); err != nil {
		t.Fatal(err)
	}
	job, err := service.createRiskScan(t.Context(), config, ids)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.runRiskJob(t.Context(), job.ID); err != nil {
		t.Fatal(err)
	}
	job = riskScanReadJob(t, service, job.ID)
	if job.State != "failed" || job.AICompleted != 2 || job.AIFailed != 1 || job.AIRequests != 3 {
		t.Fatalf("partial outcomes were lost: %+v", job)
	}
	riskScanTestHTTP(t, service, http.MethodPost, "/api/risk/jobs/"+job.ID+"/retry", nil, http.StatusAccepted)
	if err := service.runRiskJob(t.Context(), job.ID); err != nil {
		t.Fatal(err)
	}
	job = riskScanReadJob(t, service, job.ID)
	mu.Lock()
	copied := map[int]int{6: counts[6], 7: counts[7], 8: counts[8]}
	mu.Unlock()
	if job.State != "complete" || job.AIRequests != 4 || copied[6] != 1 || copied[7] != 1 || copied[8] != 2 {
		t.Fatalf("retry repeated successful accounts: job=%+v calls=%v", job, copied)
	}
	second, err := service.createRiskScan(t.Context(), config, ids)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.runRiskJob(t.Context(), second.ID); err != nil {
		t.Fatal(err)
	}
	second = riskScanReadJob(t, service, second.ID)
	if second.AIRequests != 0 || second.AICached != 3 {
		t.Fatalf("unchanged account evidence was sent again: %+v", second)
	}
}

func TestRiskScanRealDatabasesKeepCheckpointsAndCacheAcrossRestart(t *testing.T) {
	for _, dialect := range []string{"postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			dsn := os.Getenv("NATIVE_AUDIT_" + strings.ToUpper(dialect) + "_DSN")
			if dsn == "" {
				t.Skip("real database DSN is not configured")
			}
			admin, err := openDatabase(dialect, dsn)
			if err != nil {
				t.Fatal(err)
			}
			defer admin.Close()
			namespace := fmt.Sprintf("risk_scan_%d", time.Now().UnixNano())
			var db *sql.DB
			if dialect == "postgres" {
				if _, err := admin.ExecContext(t.Context(), "CREATE SCHEMA "+namespace); err != nil {
					t.Fatal(err)
				}
				defer admin.ExecContext(context.Background(), "DROP SCHEMA "+namespace+" CASCADE")
				config, err := pgx.ParseConfig(dsn)
				if err != nil {
					t.Fatal(err)
				}
				config.RuntimeParams["search_path"] = namespace
				db = stdlib.OpenDB(*config)
			} else {
				if _, err := admin.ExecContext(t.Context(), "CREATE DATABASE "+namespace); err != nil {
					t.Fatal(err)
				}
				defer admin.ExecContext(context.Background(), "DROP DATABASE "+namespace)
				config, err := mysql.ParseDSN(dsn)
				if err != nil {
					t.Fatal(err)
				}
				config.DBName = namespace
				db, err = openDatabase("mysql", config.FormatDSN())
				if err != nil {
					t.Fatal(err)
				}
			}
			defer db.Close()
			service := riskTestService()
			config, ids, _ := seedRiskScanAccounts(t, service, 1)
			var requests atomic.Int64
			provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				fmt.Fprint(w, `{"choices":[{"message":{"content":"{\"risk_level\":\"high\",\"confidence\":0.9,\"evidence_ids\":[\"token_fanout_with_burst\"],\"reason\":\"Review supplied evidence\",\"recommendation\":\"review\"}"}}]}`)
			}))
			defer provider.Close()
			config.AI.Enabled, config.AI.BaseURL, config.AI.APIKey, config.AI.Model = true, provider.URL, "fixture-key", "fixture-model"
			database := &dashboardService{config: Config{Mode: "live"}, now: service.now, management: queryDB{db: db, driver: dialect}}
			bindStore := func(target *dashboardService) {
				target.risk = newRiskControlStore(database)
				target.risk.readUser = service.risk.readUser
			}
			reader := service.risk.readUser
			bindStore(service)
			service.risk.readUser = reader
			if err := service.risk.put(t.Context(), "config", config); err != nil {
				t.Fatal(err)
			}
			job, err := service.createRiskScan(t.Context(), config, ids)
			if err != nil {
				t.Fatal(err)
			}
			if err := service.runRiskJob(t.Context(), job.ID); err != nil {
				t.Fatal(err)
			}
			restarted := riskTestService()
			restarted.network = service.network
			restarted.config.NetworkHistoryComplete = true
			bindStore(restarted)
			restarted.risk.readUser = reader
			stored := riskScanReadJob(t, restarted, job.ID)
			if stored.State != "complete" || stored.AIRequests != 1 {
				t.Fatalf("job did not survive restart: %+v", stored)
			}
			if err := restarted.runRiskJob(t.Context(), job.ID); err != nil || requests.Load() != 1 {
				t.Fatalf("completed checkpoint repeated work: err=%v requests=%d", err, requests.Load())
			}
			next, err := restarted.createRiskScan(t.Context(), config, ids)
			if err != nil {
				t.Fatal(err)
			}
			if err := restarted.runRiskJob(t.Context(), next.ID); err != nil {
				t.Fatal(err)
			}
			next = riskScanReadJob(t, restarted, next.ID)
			if next.AICached != 1 || next.AIRequests != 0 || requests.Load() != 1 {
				t.Fatalf("durable cache did not survive restart: job=%+v requests=%d", next, requests.Load())
			}
		})
	}
}

func TestRiskScanInterruptedResumeDoesNotRepeatCompletedItems(t *testing.T) {
	service := riskTestService()
	config, ids, _ := seedRiskScanAccounts(t, service, 2)
	config.AI.Concurrency = 1
	secondStarted, release := make(chan struct{}), make(chan struct{})
	var requests atomic.Int64
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		if requests.Add(1) == 2 {
			close(secondStarted)
			select {
			case <-r.Context().Done():
				return
			case <-release:
			}
		}
		fmt.Fprint(w, `{"choices":[{"message":{"content":"{\"risk_level\":\"high\",\"confidence\":0.9,\"evidence_ids\":[\"token_fanout_with_burst\"],\"reason\":\"Review supplied evidence\",\"recommendation\":\"review\"}"}}]}`)
	}))
	defer provider.Close()
	defer close(release)
	config.AI.Enabled, config.AI.BaseURL, config.AI.APIKey, config.AI.Model = true, provider.URL, "fixture-key", "fixture-model"
	if err := service.risk.put(t.Context(), "config", config); err != nil {
		t.Fatal(err)
	}
	job, err := service.createRiskScan(t.Context(), config, ids)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	done := make(chan error, 1)
	go func() { done <- service.runRiskJob(ctx, job.ID) }()
	select {
	case <-secondStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("second AI item did not start")
	}
	stop()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("shutdown returned %v, want context cancellation", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("worker ignored shutdown")
	}
	stored := riskScanReadJob(t, service, job.ID)
	if stored.State != "pending" || stored.AICompleted != 1 || stored.AIQueued != 1 {
		t.Fatalf("shutdown discarded item checkpoints: %+v", stored)
	}
	if err := service.runRiskJob(t.Context(), job.ID); err != nil {
		t.Fatal(err)
	}
	stored = riskScanReadJob(t, service, job.ID)
	if stored.State != "complete" || stored.AICompleted != 2 || stored.AIRequests != 3 || requests.Load() != 3 {
		t.Fatalf("resume repeated successful AI: job=%+v requests=%d", stored, requests.Load())
	}
}

func TestRiskScanPolicyChangeCancelsInFlightResult(t *testing.T) {
	service := riskTestService()
	config, ids, writes := seedRiskScanAccounts(t, service, 1)
	config.AutoExecute, config.DryRun = true, false
	started, release := make(chan struct{}), make(chan struct{})
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		close(started)
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer provider.Close()
	defer close(release)
	config.AI.Enabled, config.AI.BaseURL, config.AI.APIKey, config.AI.Model = true, provider.URL, "fixture-key", "fixture-model"
	if err := service.risk.put(t.Context(), "config", config); err != nil {
		t.Fatal(err)
	}
	job, err := service.createRiskScan(t.Context(), config, ids)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- service.runRiskJob(t.Context(), job.ID) }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("AI did not start")
	}
	changed := config
	changed.Version++
	changed.Whitelist = ids
	if err := service.risk.put(t.Context(), "config", changed); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("changed policy did not interrupt provider work")
	}
	stored := riskScanReadJob(t, service, job.ID)
	if stored.State != "stale" || writes.Load() != 0 {
		t.Fatalf("stale result retained action authority: %+v writes=%d", stored, writes.Load())
	}
}

func TestRiskManualDeepResultKeepsConcurrentFalsePositiveReview(t *testing.T) {
	service := riskTestService()
	config, _, _ := seedRiskScanAccounts(t, service, 1)
	started, release := make(chan struct{}), make(chan struct{})
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		close(started)
		<-release
		riskAIExecutionEnvelope(w, map[string]any{
			"risk_level": "high", "confidence": .9, "evidence_ids": []string{"token_fanout_with_burst"},
			"reason": "Review supplied evidence", "recommendation": "review",
		})
	}))
	defer provider.Close()
	var released sync.Once
	defer released.Do(func() { close(release) })
	config.AI.Enabled, config.AI.BaseURL, config.AI.APIKey, config.AI.Model = true, provider.URL, "fixture-key", "fixture-model"
	if err := service.risk.put(t.Context(), "config", config); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := service.assessRiskUser(t.Context(), 101, config, "manual-review-race", service.now().Unix())
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("manual AI did not start")
	}
	riskScanTestHTTP(t, service, http.MethodPut, "/api/risk/users/101/review", map[string]any{
		"assessment_id": "manual-review-race", "status": "false_positive", "reason": "Verified expected enterprise traffic",
	}, http.StatusOK)
	released.Do(func() { close(release) })
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	var assessment riskAssessment
	if _, err := service.risk.get(t.Context(), "assessment:manual-review-race", &assessment); err != nil {
		t.Fatal(err)
	}
	if assessment.Review == nil || assessment.Review.Status != "false_positive" ||
		assessment.AutoEligible || assessment.ProposedAction != "observe" {
		t.Fatalf("AI completion overwrote human feedback: %+v", assessment)
	}
}

func TestRiskScanRecoversVerifiedActionBeforeUserCheckpoint(t *testing.T) {
	service := riskTestService()
	config, ids, _ := seedRiskScanAccounts(t, service, 1)
	_, writes := riskTestUser(service, 1)
	config.AutoExecute, config.DryRun = true, false
	if err := service.risk.put(t.Context(), "config", config); err != nil {
		t.Fatal(err)
	}
	job, err := service.createRiskScan(t.Context(), config, ids)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.runRiskJob(t.Context(), job.ID); err != nil {
		t.Fatal(err)
	}
	var user riskScanUserProgress
	if _, err := service.risk.get(t.Context(), riskScanUserKey(job.ID, 101), &user); err != nil {
		t.Fatal(err)
	}
	user.ActionDone, user.Banned = false, false
	job = riskScanReadJob(t, service, job.ID)
	job.State = "pending"
	if err := service.risk.putMany(t.Context(), map[string]any{"job:" + job.ID: job, riskScanUserKey(job.ID, 101): user}); err != nil {
		t.Fatal(err)
	}
	if err := service.runRiskJob(t.Context(), job.ID); err != nil {
		t.Fatal(err)
	}
	stored := riskScanReadJob(t, service, job.ID)
	if stored.State != "complete" || stored.Banned != 1 || *writes != 1 {
		t.Fatalf("verified own action prevented safe recovery or executed again: job=%+v writes=%d", stored, *writes)
	}
}

func TestRiskScanMatrixKeepsExclusiveWindowAndETARequiresRealSamples(t *testing.T) {
	service := riskTestService()
	riskTestUser(service, 1)
	now := service.now().Unix()
	var matrix struct {
		WindowStart int64 `json:"window_start"`
		WindowEnd   int64 `json:"window_end"`
	}
	if err := json.Unmarshal(riskScanTestHTTP(t, service, http.MethodGet, "/api/risk/account-matrix", nil, http.StatusOK), &matrix); err != nil {
		t.Fatal(err)
	}
	if matrix.WindowEnd != now+1 {
		t.Fatalf("matrix fixture no longer reproduces exclusive current second: %+v", matrix)
	}
	var job riskScanJob
	if err := json.Unmarshal(riskScanTestHTTP(t, service, http.MethodPost, "/api/risk/scan", map[string]any{
		"mode": "matrix", "user_ids": []int64{101}, "window_start": matrix.WindowStart, "window_end": matrix.WindowEnd,
	}, http.StatusAccepted), &job); err != nil {
		t.Fatal(err)
	}
	if job.WindowStart != matrix.WindowStart || job.WindowEnd != matrix.WindowEnd {
		t.Fatalf("matrix review changed its source window: job=%+v matrix=%+v", job, matrix)
	}
	job.State, job.AICached, job.AIQueued, job.ElapsedMillis = "running", 1000, 2, 120000
	if publicRiskJob(job)["eta_seconds"] != (*int64)(nil) {
		t.Fatalf("cache and rule time fabricated a provider ETA: %+v", publicRiskJob(job))
	}
	job.AIReviewMillis, job.AIReviewsMeasured, job.Config.AI.Concurrency = 2000, 2, 2
	eta := publicRiskJob(job)["eta_seconds"].(*int64)
	if eta == nil || *eta != 1 {
		t.Fatalf("ETA did not use measured uncached review duration: %v", eta)
	}
}

func TestRiskScanDefaultScopeExcludesMissingSourceAccountsWithoutCertifyingSafety(t *testing.T) {
	service := riskTestService()
	config, _, _ := seedRiskScanAccounts(t, service, 1)
	read := service.risk.readUser
	service.risk.readUser = func(ctx context.Context, id int64) (riskUserState, error) {
		if id == 999 {
			return riskUserState{}, riskFailure(http.StatusNotFound, "source account no longer exists")
		}
		return read(ctx, id)
	}
	if err := service.network.Add(t.Context(), networkEvent{
		ID: "orphaned-account-call", Source: "api_call", UserID: 999, TokenID: 999,
		OccurredAt: service.now().Unix() - 5, Result: "success", IP: "9.9.9.9",
	}); err != nil {
		t.Fatal(err)
	}
	if err := service.risk.put(t.Context(), "config", config); err != nil {
		t.Fatal(err)
	}
	job, err := service.createRiskScanWithOptions(t.Context(), config, nil, "rules", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.runRiskJob(t.Context(), job.ID); err != nil {
		t.Fatal(err)
	}
	job = riskScanReadJob(t, service, job.ID)
	var excluded riskAssessment
	if _, err := service.risk.get(t.Context(), "assessment:"+riskScanAssessmentID(job.ID, 999), &excluded); err != nil {
		t.Fatal(err)
	}
	if job.State != "complete" || job.AccountsExcluded != 1 || job.RulesChecked != 2 ||
		excluded.Level != "unknown" || excluded.AutoEligible || !excluded.Whitelisted {
		t.Fatalf("missing source became a batch failure or certified safe: job=%+v assessment=%+v", job, excluded)
	}
	explicit, err := service.createRiskScanWithOptions(t.Context(), config, []int64{999}, "deep", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.runRiskJob(t.Context(), explicit.ID); err != nil {
		t.Fatal(err)
	}
	explicit = riskScanReadJob(t, service, explicit.ID)
	if explicit.State != "failed" || len(explicit.Errors) == 0 || explicit.AccountsExcluded != 0 {
		t.Fatalf("explicit unavailable target was silently swallowed: %+v", explicit)
	}
}
