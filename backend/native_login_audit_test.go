package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

type nativeAuditFixtureRow struct {
	nativeLoginAuditRow
	category, action string
	success          bool
	kind             int64
}

type nativeAuditFixture struct {
	mu      sync.Mutex
	tables  map[string][]nativeAuditFixtureRow
	columns map[string][]string
	schemas int
	queries []string
	readErr error
}

type nativeAuditDriver struct{ fixture *nativeAuditFixture }
type nativeAuditConn struct{ fixture *nativeAuditFixture }

func (d nativeAuditDriver) Open(string) (driver.Conn, error) { return &nativeAuditConn{d.fixture}, nil }
func (c *nativeAuditConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("not supported")
}
func (c *nativeAuditConn) Close() error { return nil }
func (c *nativeAuditConn) Begin() (driver.Tx, error) {
	return nil, errors.New("source writes are forbidden")
}
func (c *nativeAuditConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f := c.fixture
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queries = append(f.queries, query)
	table := "logs"
	if strings.Contains(query, "audit_logs") {
		table = "audit_logs"
	}
	if strings.Contains(query, "WHERE 1=0") {
		f.schemas++
		columns, found := f.columns[table]
		if !found {
			return nil, &mysql.MySQLError{Number: 1146}
		}
		return &networkDBRows{columns: columns}, nil
	}
	if f.readErr != nil {
		return nil, f.readErr
	}
	if strings.Contains(query, "MAX(id)") {
		var maximum int64
		for _, row := range f.tables[table] {
			maximum = max(maximum, row.id)
		}
		return &networkDBRows{columns: []string{"maximum"}, values: [][]driver.Value{{maximum}}}, nil
	}
	if strings.Contains(query, "WHERE id>") {
		rows := &networkDBRows{columns: []string{"id", "created_at", "user_id", "ip", "user_agent", "other", "event_id", "request_id"}}
		source := append([]nativeAuditFixtureRow(nil), f.tables[table]...)
		sort.Slice(source, func(i, j int) bool { return source[i].id < source[j].id })
		for _, row := range source {
			if row.id <= args[0].Value.(int64) || row.id > args[1].Value.(int64) {
				continue
			}
			if table == "audit_logs" && (row.category != "login" || row.action != "login" || !row.success) ||
				table == "logs" && row.kind != 7 {
				continue
			}
			rows.values = append(rows.values, []driver.Value{row.id, row.at, row.user, row.ip, row.agent, row.other, row.event, row.request})
			if len(rows.values) == nativeLoginBatchSize {
				break
			}
		}
		return rows, nil
	}
	return nil, fmt.Errorf("unexpected source SQL: %s", query)
}

func nativeAuditTestSource(t *testing.T, fixture *nativeAuditFixture) *sql.DB {
	t.Helper()
	name := fmt.Sprintf("native-audit-%d", networkDBCounter.Add(1))
	sql.Register(name, nativeAuditDriver{fixture})
	db, err := sql.Open(name, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func nativeAuditColumns() map[string][]string {
	return map[string][]string{
		"audit_logs": {"id", "created_at", "user_id", "category", "action", "success", "ip", "user_agent", "other", "event_id", "request_id"},
		"logs":       {"id", "created_at", "user_id", "type", "ip", "other"},
	}
}

func nativeAuditStore(t *testing.T, fixture *nativeAuditFixture, dialect string) (*networkStore, *networkDBState) {
	t.Helper()
	state := newNetworkDBState()
	s := networkTestService()
	s.config.Mode = "live"
	s.management = queryDB{db: networkTestDB(t, state), driver: dialect}
	s.logs = queryDB{db: nativeAuditTestSource(t, fixture), driver: dialect}
	s.network = newNetworkStore(s)
	return s.network, state
}

func nativeAuditRowsFixture() map[string][]nativeAuditFixtureRow {
	return map[string][]nativeAuditFixtureRow{
		"audit_logs": {
			{nativeLoginAuditRow: nativeLoginAuditRow{id: 1, at: 100, user: 42, ip: "::ffff:8.8.8.8", agent: "Browser UA", other: `{"login_method":"password"}`, event: "event-a", request: "request-a"}, category: "login", action: "login", success: true},
			{nativeLoginAuditRow: nativeLoginAuditRow{id: 2, at: 101, user: 42}, category: "security", action: "user.create", success: true},
			{nativeLoginAuditRow: nativeLoginAuditRow{id: 3, at: 102, user: 42}, category: "login", action: "login", success: false},
		},
		"logs": {
			{nativeLoginAuditRow: nativeLoginAuditRow{id: 7, at: 90, user: 42, ip: "1.1.1.1", other: `{"login_method":"passkey","user_agent":"Legacy UA"}`}, kind: 7},
			{nativeLoginAuditRow: nativeLoginAuditRow{id: 8, at: 91, user: 42}, kind: 8},
		},
	}
}

func TestNativeLoginAuditImportsBothEpochsAndKeepsIdentitySemantics(t *testing.T) {
	for _, dialect := range []string{"postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			fixture := &nativeAuditFixture{tables: nativeAuditRowsFixture(), columns: nativeAuditColumns()}
			store, state := nativeAuditStore(t, fixture, dialect)
			history := networkTestEvent("historic-browser", networkSourceLogin, "9.9.9.9", 42, 0)
			history.BrowserID = "historical-signed-browser"
			if err := store.Add(t.Context(), history); err != nil {
				t.Fatal(err)
			}
			status, err := store.syncNativeLoginAudit(t.Context(), false)
			if err != nil || status.Imported != 2 || !status.Complete || status.State != "available" {
				t.Fatalf("native import: %+v %v", status, err)
			}
			if state.meta["login_audit_logs_cursor"] != "3" || state.meta["login_logs_cursor"] != "8" {
				t.Fatalf("independent epoch cursors lost: %+v", state.meta)
			}
			events, err := store.Events(t.Context(), networkSourceLogin, 0, 0)
			if err != nil || len(events) != 3 {
				t.Fatalf("history/native events: %+v %v", events, err)
			}
			for _, event := range events {
				if event.ID == history.ID {
					if event.BrowserID != history.BrowserID {
						t.Fatal("historical event changed")
					}
					continue
				}
				if event.BrowserID != "" || event.SessionID != "" || event.UserID != 42 || event.Result != "success" ||
					event.Source != networkSourceLogin || event.UserAgent == "" || event.Method == "" || len(event.Device) != 0 {
					t.Fatalf("native audit invented identity or lost metadata: %+v", event)
				}
			}
			status, err = store.syncNativeLoginAudit(t.Context(), false)
			if err != nil || status.Imported != 0 || len(state.events) != 3 {
				t.Fatalf("native import was not idempotent: %+v %v", status, err)
			}
			for _, query := range fixture.queries {
				if !strings.HasPrefix(query, "SELECT ") {
					t.Fatalf("source write detected: %s", query)
				}
				if strings.Contains(query, "CAST(other AS") &&
					(dialect == "postgres" && !strings.Contains(query, "AS TEXT") || dialect == "mysql" && !strings.Contains(query, "AS CHAR")) {
					t.Fatalf("JSON source cast uses wrong dialect: %s", query)
				}
			}
		})
	}
}

func TestNativeLoginAuditCommitFailureLeavesEventsAndCursorAtomic(t *testing.T) {
	fixture := &nativeAuditFixture{tables: nativeAuditRowsFixture(), columns: nativeAuditColumns()}
	store, state := nativeAuditStore(t, fixture, "postgres")
	state.commitErr = errors.New("commit interrupted")
	if _, err := store.syncNativeLoginAudit(t.Context(), false); err == nil {
		t.Fatal("failed management commit became success")
	}
	if len(state.events) != 0 || state.meta["login_audit_logs_cursor"] != "" || store.nativeLoginAuditStatus().State != "error" {
		t.Fatalf("failed batch advanced or lost error status: %+v %+v", state.meta, store.nativeLoginAuditStatus())
	}
	state.commitErr = nil
	status, err := store.syncNativeLoginAudit(t.Context(), true)
	if err != nil || status.Imported != 2 {
		t.Fatalf("retry did not resume safely: %+v %v", status, err)
	}
}

func TestNativeLoginAuditMissingTableAndSchemaAreCachedWithoutSourceWrites(t *testing.T) {
	fixture := &nativeAuditFixture{tables: map[string][]nativeAuditFixtureRow{}, columns: map[string][]string{}}
	store, _ := nativeAuditStore(t, fixture, "mysql")
	for range 2 {
		status, err := store.syncNativeLoginAudit(t.Context(), false)
		if err != nil || status.State != "unavailable" || len(status.Sources) != 2 || status.Sources[0].State != "missing_table" {
			t.Fatalf("missing source status: %+v %v", status, err)
		}
	}
	if fixture.schemas != 2 {
		t.Fatalf("missing tables repeatedly queried: %d", fixture.schemas)
	}
	fixture.columns = nativeAuditColumns()
	fixture.columns["audit_logs"] = []string{"id", "created_at", "user_id", "category", "action", "success"}
	delete(fixture.columns, "logs")
	status, err := store.nativeLoginAuditCapabilities(t.Context(), true)
	if err != nil || status.State != "unavailable" || status.Sources[0].State != "unsupported_schema" {
		t.Fatalf("missing IP was declared supported: %+v %v", status, err)
	}
}

func TestNativeLoginAuditInvalidMetadataAndCancellationNeverAdvance(t *testing.T) {
	fixture := &nativeAuditFixture{tables: nativeAuditRowsFixture(), columns: nativeAuditColumns()}
	fixture.tables["audit_logs"][0].other = "{invalid"
	store, state := nativeAuditStore(t, fixture, "postgres")
	if _, err := store.syncNativeLoginAudit(t.Context(), false); err == nil || len(state.events) != 0 {
		t.Fatal("malformed audit metadata became an empty successful read")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := store.syncNativeLoginAudit(ctx, true); !errors.Is(err, context.Canceled) ||
		state.meta["login_audit_logs_cursor"] != "" {
		t.Fatalf("cancelled import advanced: %v %+v", err, state.meta)
	}
}

func TestNativeLoginAuditUTF8AgentIsBoundedWithoutInventingBrowserID(t *testing.T) {
	row := nativeLoginAuditRow{id: 1, at: 100, user: 42, ip: "1.1.1.1", agent: strings.Repeat("浏", 512), other: "{}"}
	event, err := nativeLoginEvent(row, "audit_logs")
	if err != nil || len(event.UserAgent) > 1024 || event.UserAgent == "" || event.BrowserID != "" ||
		event.Metadata["user_agent_truncated"] != "true" {
		t.Fatalf("Unicode UA handling: %+v %v", event, err)
	}
}

func TestNativeLoginAuditStatusIsIndependentAndOperationalErrorsRetry(t *testing.T) {
	fixture := &nativeAuditFixture{tables: nativeAuditRowsFixture(), columns: nativeAuditColumns()}
	store, _ := nativeAuditStore(t, fixture, "postgres")
	status, err := store.syncNativeLoginAudit(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	refreshed, err := store.nativeLoginAuditCapabilities(t.Context(), true)
	if err != nil || refreshed.LastSync != status.LastSync || refreshed.Imported != status.Imported || refreshed.Complete != status.Complete {
		t.Fatalf("readiness erased sync result: %+v %+v %v", status, refreshed, err)
	}
	refreshed.Sources[0].Cursor = 999
	refreshed.Sources[0].Columns["ip"] = false
	stored := store.nativeLoginAuditStatus()
	if stored.Sources[0].Cursor == 999 || !stored.Sources[0].Columns["ip"] {
		t.Fatal("returned status mutated shared state")
	}
	fixture.readErr = errors.New("temporary source outage")
	if _, err := store.syncNativeLoginAudit(t.Context(), false); err == nil || store.nativeLoginAuditStatus().State != "error" {
		t.Fatal("operational failure did not persist")
	}
	fixture.readErr = nil
	if status, err := store.syncNativeLoginAudit(t.Context(), false); err != nil || status.State != "available" {
		t.Fatalf("transient error was cached as a skipped success: %+v %v", status, err)
	}
}

func TestNativeLoginAuditRemovedSourceNeverLeaksIntoQueries(t *testing.T) {
	s := networkTestService()
	s.network = newNetworkStore(s)
	event := networkTestEvent("removed", "registration", "1.1.1.1", 42, 0)
	s.network.events["registration:removed"] = event
	for _, source := range []string{"", networkSourceLogin} {
		events, err := s.network.Events(t.Context(), source, 0, 0)
		if err != nil || len(events) != 0 {
			t.Fatalf("removed source exposed: %+v %v", events, err)
		}
	}
	if _, err := s.network.Events(t.Context(), "registration", 0, 0); err == nil {
		t.Fatal("removed source filter accepted")
	}
	r := newRouter(s.config, s)
	response := httptest.NewRecorder()
	r.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/internal/probe/events", strings.NewReader("{}")))
	if response.Code != http.StatusNotFound {
		t.Fatalf("removed ingest route still exists: %d", response.Code)
	}
}

func TestNativeLoginAuditRetainedRiskProjectionHidesRemovedFields(t *testing.T) {
	original := json.RawMessage(`{"id":"retained","features":{"login_ips":["1.1.1.1"],"registration_ips":["9.9.9.9"],"registration_successes":1},"assessment":{"features":{"registration_ips":["8.8.8.8"],"login_successes":2}},"user_created_at":100}`)
	projected := projectRetainedRiskPayload(original)
	if strings.Contains(string(projected), "registration_") || !strings.Contains(string(projected), "login_ips") ||
		!strings.Contains(string(projected), "user_created_at") || !strings.Contains(string(original), "registration_ips") {
		t.Fatalf("retained projection changed storage or leaked removed fields: %s", projected)
	}
}

func TestNativeLoginAuditRealDatabases(t *testing.T) {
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
			namespace := fmt.Sprintf("native_audit_%d", time.Now().UnixNano())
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
			exec := func(query string, values ...any) {
				t.Helper()
				if _, err := db.ExecContext(t.Context(), bindQuery(dialect, query), values...); err != nil {
					t.Fatal(err)
				}
			}
			exec(`CREATE TABLE audit_logs (id BIGINT PRIMARY KEY,created_at BIGINT,user_id BIGINT,category VARCHAR(24),action VARCHAR(128),success BOOLEAN,ip VARCHAR(64),user_agent VARCHAR(512),other JSON,event_id VARCHAR(64),request_id VARCHAR(64))`)
			exec(`CREATE TABLE logs (id BIGINT PRIMARY KEY,created_at BIGINT,user_id BIGINT,type INT,ip VARCHAR(64),other TEXT)`)
			exec("INSERT INTO audit_logs VALUES (?,?,?,?,?,?,?,?,?,?,?)", 1, 200, 42, "login", "login", true, "8.8.8.8", "Native browser", `{"login_method":"password"}`, "event-a", "request-a")
			exec("INSERT INTO audit_logs VALUES (?,?,?,?,?,?,?,?,?,?,?)", 2, 201, 42, "security", "user.create", true, "9.9.9.9", "Admin browser", `{}`, "event-b", "request-b")
			exec("INSERT INTO audit_logs VALUES (?,?,?,?,?,?,?,?,?,?,?)", 3, 202, 42, "login", "login", false, "9.9.9.9", "Failed browser", `{}`, "event-c", "request-c")
			exec("INSERT INTO logs VALUES (?,?,?,?,?,?)", 7, 100, 42, 7, "1.1.1.1", `{"login_method":"passkey","user_agent":"Legacy browser"}`)
			exec("INSERT INTO logs VALUES (?,?,?,?,?,?)", 8, 101, 42, 8, "9.9.9.9", `{}`)
			snapshot := func() map[string][]string {
				t.Helper()
				result := map[string][]string{}
				for _, table := range []string{"audit_logs", "logs"} {
					rows, err := db.QueryContext(t.Context(), "SELECT * FROM "+table+" ORDER BY id")
					if err != nil {
						t.Fatal(err)
					}
					columns, _ := rows.Columns()
					for rows.Next() {
						values := make([]any, len(columns))
						pointers := make([]any, len(columns))
						for i := range values {
							pointers[i] = &values[i]
						}
						if err := rows.Scan(pointers...); err != nil {
							t.Fatal(err)
						}
						raw, _ := json.Marshal(values)
						result[table] = append(result[table], string(raw))
					}
					if err := errors.Join(rows.Err(), rows.Close()); err != nil {
						t.Fatal(err)
					}
				}
				return result
			}
			before := snapshot()
			s := networkTestService()
			s.config.Mode = "live"
			s.logs, s.management = queryDB{db: db, driver: dialect}, queryDB{db: db, driver: dialect}
			s.network = newNetworkStore(s)
			status, err := s.network.syncNativeLoginAudit(t.Context(), true)
			if err != nil || status.Imported != 2 || !status.Complete {
				t.Fatalf("real native import: %+v %v", status, err)
			}
			status, err = s.network.syncNativeLoginAudit(t.Context(), false)
			if err != nil || status.Imported != 0 || !reflect.DeepEqual(before, snapshot()) {
				t.Fatalf("idempotence/source immutability failed: %+v %v", status, err)
			}
			events, err := s.network.Snapshot(t.Context())
			if err != nil || len(events) != 2 {
				t.Fatalf("real stored events: %+v %v", events, err)
			}
			for _, event := range events {
				if event.Source != networkSourceLogin || event.BrowserID != "" || len(event.Device) != 0 ||
					event.UserAgent == "" || event.Result != "success" {
					t.Fatalf("real native identity changed: %+v", event)
				}
			}
			// A rejected event and its cursor share one management transaction.
			s.logReadFloor.Store(150)
			events, err = s.network.Snapshot(t.Context())
			if err != nil || len(events) != 1 || events[0].OccurredAt != 200 {
				t.Fatalf("real retained audit floor: %+v %v", events, err)
			}
			exec("INSERT INTO audit_logs VALUES (?,?,?,?,?,?,?,?,?,?,?)", 4, 140, 42, "login", "login", true, "8.8.4.4", "Older browser", `{}`, "event-d", "request-d")
			exec("INSERT INTO audit_logs VALUES (?,?,?,?,?,?,?,?,?,?,?)", 5, 210, 42, "login", "login", true, "8.8.4.4", "New browser", `{}`, "event-e", "request-e")
			status, err = s.network.syncNativeLoginAudit(t.Context(), false)
			if err != nil || status.Imported != 1 {
				t.Fatalf("real incremental floor: %+v %v", status, err)
			}
			events, err = s.network.Snapshot(t.Context())
			if err != nil || len(events) != 2 {
				t.Fatalf("real bounded audit snapshot: %+v %v", events, err)
			}
			invalid := events[0]
			invalid.ID, invalid.UserID = "invalid-atomic-event", -1
			if err := s.network.saveNetworkBatch(t.Context(), []networkEvent{invalid}, "atomic_test_cursor", 900); err == nil {
				t.Fatal("invalid batch committed")
			}
			cursor, err := s.network.getMeta(t.Context(), "atomic_test_cursor")
			if err != nil || cursor != "" {
				t.Fatalf("failed real transaction advanced cursor: %s %v", cursor, err)
			}
			exec("DROP TABLE audit_logs")
			exec("DROP TABLE logs")
			status, err = s.network.nativeLoginAuditCapabilities(t.Context(), true)
			if err != nil || status.State != "unavailable" {
				t.Fatalf("real missing-table status: %+v %v", status, err)
			}
		})
	}
}
