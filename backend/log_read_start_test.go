package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func cutoffTestService(t *testing.T) *dashboardService {
	t.Helper()
	s := networkTestService()
	s.config.DataDir = t.TempDir()
	s.config.ConnectionSettingsFile = filepath.Join(s.config.DataDir, "connections.json")
	s.config.connectionBase = map[string]string{"APP_MODE": "demo"}
	s.config.Location = time.UTC
	s.network = newNetworkStore(s)
	if err := writePrivateJSON(s.config.ConnectionSettingsFile, savedConnections{Values: map[string]string{"APP_MODE": "demo"}}); err != nil {
		t.Fatal(err)
	}
	return s
}

func saveCutoffRequest(s *dashboardService, body string) *httptest.ResponseRecorder {
	response := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(response)
	c.Request = httptest.NewRequest(http.MethodPut, "/api/system/connections", strings.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	s.saveSystemConnectionsHTTP(c)
	return response
}

func TestLogReadStartLocksServerNowAndSurvivesOtherConnectionSaves(t *testing.T) {
	s := cutoffTestService(t)
	response := saveCutoffRequest(s, `{"values":{},"log_read_start":{"mode":"now"}}`)
	if response.Code != http.StatusOK || s.logReadStart() != s.now().Unix() {
		t.Fatalf("lock server time: %d %s", response.Code, response.Body.String())
	}
	locked := s.logReadStart()
	response = saveCutoffRequest(s, `{"values":{"NETWORK_HISTORY_COMPLETE":"true"}}`)
	if response.Code != http.StatusOK {
		t.Fatalf("unrelated save lost lock: %d %s", response.Code, response.Body.String())
	}
	saved, err := readConnections(s.config.ConnectionSettingsFile)
	if err != nil || saved.LogReadStart != locked {
		t.Fatalf("persisted floor was erased: %+v %v", saved, err)
	}
	loaded, err := loadSavedConnectionConfig(func(key string) string {
		switch key {
		case "APP_MODE":
			return "demo"
		case "DATA_DIR":
			return s.config.DataDir
		case "SITEADMIN_CONFIG_FILE":
			return s.config.ConnectionSettingsFile
		case "IGNORE_SAVED_CONNECTIONS":
			return "true"
		}
		return ""
	})
	if err != nil || loaded.LogReadStart != locked {
		t.Fatalf("restart/preview erased floor: %+v %v", loaded, err)
	}
	if result := saveCutoffRequest(s, `{"values":{},"log_read_start":{"mode":"custom","start_time":100}}`); result.Code != 400 {
		t.Fatalf("locked floor changed: %d %s", result.Code, result.Body.String())
	}
	if result := saveCutoffRequest(s, `{"values":{},"log_read_start":{"mode":"custom","start_time":0}}`); result.Code != 400 {
		t.Fatal("locked floor could be cleared")
	}
	if result := saveCutoffRequest(s, `{"values":{},"log_read_start":null}`); result.Code != 200 || s.logReadStart() != locked {
		t.Fatal("null draft erased a locked floor")
	}
}

func TestLogReadStartInvalidOrCheckedDraftNeverLocks(t *testing.T) {
	s := cutoffTestService(t)
	for _, draft := range []string{
		`{"mode":"custom","start_time":0}`, `{"mode":"custom","start_time":99999999999}`,
		`{"mode":"now","start_time":1}`, `{"mode":"clear"}`,
	} {
		response := saveCutoffRequest(s, `{"values":{},"log_read_start":`+draft+`}`)
		if response.Code != 400 || s.logReadStart() != 0 {
			t.Fatalf("invalid floor locked: %s %d", draft, response.Code)
		}
	}
	_, candidate, err := s.mergeConnectionDraft(connectionDraft{Values: map[string]string{}, LogReadStart: &logReadStartDraft{Mode: "custom", StartTime: 100}})
	if err != nil || candidate.LogReadStart != 100 || s.logReadStart() != 0 {
		t.Fatalf("check draft persisted: %+v %v", candidate, err)
	}
	if _, err := os.Stat(logReadStartPath(s.config.ConnectionSettingsFile)); !os.IsNotExist(err) {
		t.Fatal("draft inspection wrote immutable marker")
	}
}

func TestLogReadStartExclusiveLockRejectsConcurrentDifferentValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "connections.json")
	var successful atomic.Int32
	var wait sync.WaitGroup
	for _, at := range []int64{100, 200} {
		wait.Add(1)
		go func() {
			defer wait.Done()
			if lockLogReadStart(path, at) == nil {
				successful.Add(1)
			}
		}()
	}
	wait.Wait()
	locked, err := readLockedLogStart(path, 0)
	if successful.Load() != 1 || err != nil || locked != 100 && locked != 200 {
		t.Fatalf("competing locks: %d %d %v", successful.Load(), locked, err)
	}
	if err := lockLogReadStart(path, locked); err != nil {
		t.Fatalf("same locked value is not idempotent: %v", err)
	}
}

func TestLogReadStartFiltersRetainedEventsAndOldWindowsWithoutDeleting(t *testing.T) {
	s := cutoffTestService(t)
	for _, source := range []string{networkSourceCall, networkSourceLogin} {
		for _, at := range []int64{99, 100, 101} {
			event := networkTestEvent(source+time.Unix(at, 0).String(), source, "1.1.1.1", 42, 0)
			event.OccurredAt = at
			addNetworkTestEvent(t, s.network, event)
		}
	}
	if err := lockLogReadStart(s.config.ConnectionSettingsFile, 100); err != nil {
		t.Fatal(err)
	}
	events, err := s.network.Events(t.Context(), "", 0, 200)
	if err != nil || len(events) != 4 || len(s.network.events) != 6 {
		t.Fatalf("retained event floor/preservation: %d %d %v", len(events), len(s.network.events), err)
	}
	events, err = s.network.Events(t.Context(), networkSourceCall, 1, 99)
	if err != nil || len(events) != 0 {
		t.Fatalf("old window exposed events or returned error: %+v %v", events, err)
	}
	start, end := s.clampLogWindow(1, 99)
	if start != 99 || end != 99 {
		t.Fatalf("old window became a new window: %d %d", start, end)
	}
	events, err = s.network.Events(t.Context(), networkSourceCall, start, end)
	if err != nil || len(events) != 0 {
		t.Fatalf("already clamped empty window was rejected: %+v %v", events, err)
	}
}

func TestLogReadStartDashboardEmptyComparisonWindowReturnsZero(t *testing.T) {
	s := cutoffTestService(t)
	if err := lockLogReadStart(s.config.ConnectionSettingsFile, s.now().Unix()); err != nil {
		t.Fatal(err)
	}
	data, err := s.Dashboard(t.Context(), Period7Days)
	if err != nil || data.PreviousUsage.Requests == nil || *data.PreviousUsage.Requests != 0 {
		t.Fatalf("empty pre-floor comparison became a dashboard error: %+v %v", data.PreviousUsage, err)
	}
}

func TestLogReadStartInvalidatesPendingDashboardResults(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	var loads atomic.Int32
	cache := NewDashboardCache(time.Minute, func(context.Context, Period) (DashboardData, error) {
		count := loads.Add(1)
		if count == 1 {
			close(started)
			<-release
		}
		return DashboardData{Mode: string(rune('0' + count))}, nil
	})
	done := make(chan DashboardData, 1)
	go func() {
		data, _ := cache.Get(context.Background(), Period24Hours)
		done <- data
	}()
	<-started
	cache.Invalidate()
	close(release)
	select {
	case data := <-done:
		if data.Mode != "2" || loads.Load() != 2 {
			t.Fatalf("old pending dashboard survived floor change: %+v", data)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("dashboard invalidation did not complete")
	}
}

func TestLogReadStartExternalLockInvalidatesWarmDashboardCache(t *testing.T) {
	s := cutoffTestService(t)
	var loads atomic.Int32
	s.dashboardCache = NewDashboardCache(time.Minute, func(context.Context, Period) (DashboardData, error) {
		loads.Add(1)
		return DashboardData{Range: TimeRange{Start: time.Unix(s.logReadStart(), 0)}}, nil
	})
	s.refreshDashboardLogFloor()
	if _, err := s.dashboardCache.Get(t.Context(), Period24Hours); err != nil {
		t.Fatal(err)
	}
	// Another process only writes the shared marker; it cannot invalidate this cache.
	if err := lockLogReadStart(s.config.ConnectionSettingsFile, 100); err != nil {
		t.Fatal(err)
	}
	s.refreshDashboardLogFloor()
	data, err := s.dashboardCache.Get(t.Context(), Period24Hours)
	if err != nil || data.Range.Start.Unix() != 100 || loads.Load() != 2 {
		t.Fatalf("external cutoff kept warm dashboard data: %+v %d %v", data, loads.Load(), err)
	}
}

func TestLogReadStartCannotDisableAutomaticIPMaintenance(t *testing.T) {
	s := cutoffTestService(t)
	s.config.IPIntelligenceDir = filepath.Join(s.config.DataDir, "ip-intelligence")
	if err := writePrivateJSON(s.network.maintenancePath(), networkMaintenanceState{Settings: networkMaintenanceSettings{AutoUpdate: false, IntervalHours: 24}}); err != nil {
		t.Fatal(err)
	}
	if !s.network.maintenanceStatus().Settings.AutoUpdate {
		t.Fatal("saved false disabled automatic IP maintenance")
	}
	response := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(response)
	c.Request = httptest.NewRequest(http.MethodPut, "/api/ip/maintenance", strings.NewReader(`{"auto_update":false,"interval_hours":24,"proxy_url":"","retention_days":0}`))
	c.Request.Header.Set("Content-Type", "application/json")
	s.saveIPMaintenanceHTTP(c)
	var body map[string]any
	_ = json.Unmarshal(response.Body.Bytes(), &body)
	if response.Code != 200 || !s.network.maintenanceStatus().Settings.AutoUpdate {
		t.Fatalf("API disabled automatic IP maintenance: %d %s", response.Code, response.Body.String())
	}
}
