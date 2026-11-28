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
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

type modelTrendSQLFixture struct {
	statements []string
}

type modelTrendDriver struct{ fixture *modelTrendSQLFixture }
type modelTrendConn struct{ fixture *modelTrendSQLFixture }
type modelTrendTx struct{}

func (d modelTrendDriver) Open(string) (driver.Conn, error) {
	return &modelTrendConn{fixture: d.fixture}, nil
}
func (c *modelTrendConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("prepared statements are not used")
}
func (c *modelTrendConn) Close() error { return nil }
func (c *modelTrendConn) Begin() (driver.Tx, error) {
	return modelTrendTx{}, nil
}
func (c *modelTrendConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return modelTrendTx{}, nil
}
func (modelTrendTx) Commit() error   { return nil }
func (modelTrendTx) Rollback() error { return nil }
func (c *modelTrendConn) QueryContext(_ context.Context, statement string, _ []driver.NamedValue) (driver.Rows, error) {
	c.fixture.statements = append(c.fixture.statements, statement)
	if strings.Contains(statement, "CASE ELSE") {
		return nil, errors.New("syntax error near ELSE: CASE requires at least one WHEN")
	}
	return &networkDBRows{
		columns: []string{"period_bucket", "total_requests", "success_count", "failure_count", "known_empty_count", "empty_unknown_count"},
		values:  [][]driver.Value{{int64(0), int64(3), int64(2), int64(1), int64(1), int64(0)}},
	}, nil
}

func TestModelLogReadTrendSingleBucketSQL(t *testing.T) {
	for _, dialect := range []string{"postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			fixture := &modelTrendSQLFixture{}
			name := fmt.Sprintf("model-trend-%s-%d", dialect, time.Now().UnixNano())
			sql.Register(name, modelTrendDriver{fixture})
			db, err := sql.Open(name, "")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			tx, err := db.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true})
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			data := modelLogAnalysisData{
				TokensPresent: true,
				Trend:         []modelLogTrendPoint{{At: time.Unix(100, 0)}},
			}
			query := modelLogQuery{driver: dialect, has: map[string]bool{"completion_tokens": true},
				where: " WHERE created_at >= ? AND created_at < ? AND type IN (2, 5)",
				args:  []any{int64(100), int64(200)}}
			if err := data.readTrend(t.Context(), tx, query); err != nil {
				t.Fatalf("a recent reading floor leaves one valid bucket, but model statistics fail: %v", err)
			}
			if len(fixture.statements) != 1 || data.Trend[0].TotalRequests != 3 ||
				data.Trend[0].EmptyCount == nil || *data.Trend[0].EmptyCount != 1 {
				t.Fatalf("single-bucket statistics were lost: %+v", data.Trend)
			}
			data.Trend = nil
			if err := data.readTrend(t.Context(), tx, query); err != nil || len(fixture.statements) != 1 {
				t.Fatal("empty trend should not issue a query")
			}
		})
	}
}

func modelStatisticsDatabase(t *testing.T, dialect string) *sql.DB {
	t.Helper()
	dsn := os.Getenv("NATIVE_AUDIT_" + strings.ToUpper(dialect) + "_DSN")
	if dsn == "" {
		t.Skip("real PostgreSQL/MySQL DSN is not configured")
	}
	admin, err := openDatabase(dialect, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close() })
	namespace := fmt.Sprintf("model_statistics_%d", time.Now().UnixNano())
	var db *sql.DB
	if dialect == "postgres" {
		if _, err := admin.ExecContext(t.Context(), "CREATE SCHEMA "+namespace); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = admin.ExecContext(context.Background(), "DROP SCHEMA "+namespace+" CASCADE")
		})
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
		t.Cleanup(func() {
			_, _ = admin.ExecContext(context.Background(), "DROP DATABASE "+namespace)
		})
		config, err := mysql.ParseDSN(dsn)
		if err != nil {
			t.Fatal(err)
		}
		config.DBName = namespace
		db, err = openDatabase(dialect, config.FormatDSN())
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestModelLogRealDatabases(t *testing.T) {
	for _, dialect := range []string{"postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			db := modelStatisticsDatabase(t, dialect)
			exec := func(t *testing.T, statement string, arguments ...any) {
				t.Helper()
				if _, err := db.ExecContext(t.Context(), bindQuery(dialect, statement), arguments...); err != nil {
					t.Fatal(err)
				}
			}
			exec(t, `CREATE TABLE logs (
				id BIGINT PRIMARY KEY,created_at BIGINT,user_id BIGINT,type INT,
				model_name VARCHAR(255),completion_tokens BIGINT,quota BIGINT,
				username VARCHAR(64),channel BIGINT)`)
			for _, row := range [][]any{
				{1, 100, 42, 2, "alpha", 0, 10, "alice", 1},
				{2, 110, 43, 2, "alpha", nil, 20, "bob", 1},
				{3, 120, 42, 5, "alpha", 0, 99, "alice", 1},
				{4, 200, 42, 2, "beta", 4, 50, "alice", 2},
				{5, 300, 44, 2, "literal_%!", 0, 60, "carol", 1},
				{6, 400, 44, 2, "excluded-at-end", 2, 70, "carol", 1},
				{7, 90, 42, 2, "excluded-before-start", 2, 80, "alice", 1},
				{8, 150, 42, 7, "excluded-login", 0, 0, "alice", 1},
			} {
				exec(t, "INSERT INTO logs VALUES (?,?,?,?,?,?,?,?,?)", row...)
			}
			snapshot := func(t *testing.T) []string {
				t.Helper()
				rows, err := db.QueryContext(t.Context(), "SELECT * FROM logs ORDER BY id")
				if err != nil {
					t.Fatal(err)
				}
				defer rows.Close()
				columns, _ := rows.Columns()
				values := []string{}
				for rows.Next() {
					row := make([]any, len(columns))
					targets := make([]any, len(columns))
					for index := range row {
						targets[index] = &row[index]
					}
					if err := rows.Scan(targets...); err != nil {
						t.Fatal(err)
					}
					body, _ := json.Marshal(row)
					values = append(values, string(body))
				}
				if err := rows.Err(); err != nil {
					t.Fatal(err)
				}
				return values
			}
			before := snapshot(t)
			filter := modelLogFilters{period: Period24Hours, page: 1, pageSize: 20, sort: "request_count", order: "desc", health: "all"}
			read := func(t *testing.T, start, end int64, points []int64, f modelLogFilters) modelLogAnalysisData {
				t.Helper()
				data := modelLogAnalysisData{
					Range:  TimeRange{Start: time.Unix(start, 0), End: time.Unix(end, 0)},
					Models: []modelLogStatistics{},
				}
				for _, point := range points {
					data.Trend = append(data.Trend, modelLogTrendPoint{At: time.Unix(point, 0)})
				}
				if err := data.read(t.Context(), queryDB{db: db, driver: dialect}, f); err != nil {
					t.Fatalf("real model-statistics query failed: %v", err)
				}
				return data
			}
			t.Run("recent_global_floor_http", func(t *testing.T) {
				service := &dashboardService{
					config: Config{Mode: "live", Timezone: "UTC", Location: time.UTC, LogReadStart: 250},
					logs:   queryDB{db: db, driver: dialect},
					now:    func() time.Time { return time.Unix(400, 0) },
				}
				response := httptest.NewRecorder()
				context, _ := gin.CreateTestContext(response)
				context.Request = httptest.NewRequest(http.MethodGet, "/api/log-analysis/models?period=24h", nil)
				service.modelLogAnalysisHTTP(context)
				if response.Code != http.StatusOK {
					t.Fatalf("one-bucket real HTTP request returned %d: %s", response.Code, response.Body.String())
				}
				var data modelLogAnalysisData
				if err := json.Unmarshal(response.Body.Bytes(), &data); err != nil ||
					len(data.Trend) != 1 || data.Summary.TotalRequests != 1 || data.Range.Start.Unix() != 250 {
					t.Fatalf("floor/source counts incorrect: %+v %v", data, err)
				}
			})
			t.Run("multiple_buckets_null_tokens_and_readonly", func(t *testing.T) {
				data := read(t, 100, 400, []int64{100, 200, 300}, filter)
				if data.Summary.TotalRequests != 5 || data.Summary.SuccessCount != 4 ||
					data.Summary.FailureCount != 1 || data.Summary.KnownEmptyCount != 2 ||
					data.Summary.EmptyUnknownCount != 1 || data.Summary.EmptyCount != nil ||
					len(data.Models) != 3 || len(data.Trend) != 3 {
					t.Fatalf("real counts/nullability incorrect: %+v", data)
				}
				if data.Trend[0].TotalRequests != 3 || data.Trend[1].TotalRequests != 1 || data.Trend[2].TotalRequests != 1 {
					t.Fatalf("half-open bucket edges incorrect: %+v", data.Trend)
				}
				if len(data.Rankings.Requests) != 3 || data.Rankings.Requests[0].UserID != 42 ||
					data.Rankings.Requests[0].Count != 3 || data.Rankings.Requests[0].Quota != 60 ||
					!reflect.DeepEqual(before, snapshot(t)) {
					t.Fatalf("ranking or read-only contract changed: %+v", data.Rankings)
				}
			})
			t.Run("empty_and_zero_bucket_ranges", func(t *testing.T) {
				for _, points := range [][]int64{nil, {500}} {
					data := read(t, 500, 600, points, filter)
					if data.Summary.TotalRequests != 0 || len(data.Models) != 0 || len(data.Rankings.Requests) != 0 {
						t.Fatalf("empty source synthesized statistics: %+v", data)
					}
				}
			})
			t.Run("literal_channel_health_and_pagination", func(t *testing.T) {
				selected := filter
				selected.model, selected.channelID = "_%!", 1
				data := read(t, 100, 400, []int64{100}, selected)
				if len(data.Models) != 1 || data.Models[0].ModelName != "literal_%!" || data.Summary.TotalRequests != 1 {
					t.Fatalf("literal substring/channel filter changed: %+v", data)
				}
				selected = filter
				selected.health, selected.pageSize = "critical", 1
				first := read(t, 100, 400, []int64{100}, selected)
				selected.page = 2
				second := read(t, 100, 400, []int64{100}, selected)
				if first.TotalModels != 2 || second.TotalModels != 2 || len(first.Models) != 1 ||
					len(second.Models) != 1 || first.Models[0].ModelName == second.Models[0].ModelName ||
					first.Summary.TotalRequests != second.Summary.TotalRequests {
					t.Fatalf("health paging changed global denominators: %+v / %+v", first, second)
				}
			})
			t.Run("missing_output_tokens_remains_unknown", func(t *testing.T) {
				exec(t, "ALTER TABLE logs DROP COLUMN completion_tokens")
				// This case represents a different startup schema, not live DDL
				// against a PostgreSQL connection with a cached SELECT * plan.
				db.SetMaxIdleConns(0)
				db.SetMaxIdleConns(5)
				data := read(t, 100, 400, []int64{100}, filter)
				if data.TokensPresent || data.Summary.EmptyCount != nil || data.Summary.EmptyRate != nil ||
					data.Summary.KnownEmptyCount != 0 || data.Summary.EmptyUnknownCount != 4 ||
					data.Summary.TotalRequests != 5 {
					t.Fatalf("missing tokens became empty output: %+v", data)
				}
			})
		})
	}
}
