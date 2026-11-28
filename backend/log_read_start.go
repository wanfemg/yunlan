package main

import (
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"time"
)

type logReadStartDraft struct {
	Mode      string `json:"mode"`
	StartTime int64  `json:"start_time"`
}

func logReadStartView(at int64, timezone string, now int64) map[string]any {
	return map[string]any{"configured": at > 0, "start_time": at, "locked": at > 0, "timezone": timezone, "server_now": now}
}

func resolveLogReadStart(draft logReadStartDraft, locked, now int64) (int64, error) {
	if locked > 0 {
		if draft.Mode == "custom" && draft.StartTime == locked {
			return locked, nil
		}
		return 0, errors.New("日志读取起点已锁定，不能修改或清除。")
	}
	at := draft.StartTime
	if draft.Mode == "now" && at == 0 {
		at = now
	} else if draft.Mode != "custom" {
		return 0, errors.New("日志读取起点须选择当前时间或自定义时间。")
	}
	if at <= 0 || at > now {
		return 0, errors.New("日志读取起点须为有效且不晚于服务器当前时间的时间。")
	}
	return at, nil
}

func logReadStartPath(settings string) string { return settings + ".log-read-start.lock" }

func readLockedLogStart(settings string, saved int64) (int64, error) {
	if saved < 0 {
		return 0, errors.New("已保存的日志读取起点无效。")
	}
	if settings == "" {
		return saved, nil
	}
	path := logReadStartPath(settings)
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return 0, errors.New("日志读取起点锁文件无效。")
	}
	body, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return saved, nil
	}
	var value struct {
		StartTime int64 `json:"start_time"`
	}
	if err != nil || len(body) > 1024 || json.Unmarshal(body, &value) != nil || value.StartTime <= 0 ||
		saved > 0 && saved != value.StartTime {
		return 0, errors.New("日志读取起点锁文件不可读或与已保存配置不一致。")
	}
	return value.StartTime, nil
}

func lockLogReadStart(settings string, at int64) error {
	if settings == "" || at <= 0 {
		return errors.New("日志读取起点保存路径或时间无效。")
	}
	if err := os.MkdirAll(filepath.Dir(settings), 0700); err != nil {
		return errors.New("日志读取起点保存失败。")
	}
	file, err := os.OpenFile(logReadStartPath(settings), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		locked, readErr := readLockedLogStart(settings, 0)
		if readErr == nil && locked == at {
			return nil
		}
		return errors.New("日志读取起点已被其他保存操作锁定。")
	}
	if err != nil {
		return errors.New("日志读取起点保存失败。")
	}
	writeErr := json.NewEncoder(file).Encode(map[string]int64{"start_time": at})
	if writeErr == nil {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		return errors.New("日志读取起点写入未通过验证；请检查数据目录，锁文件保留。")
	}
	return nil
}

func (s *dashboardService) logReadStart() int64 {
	if at := s.logReadFloor.Load(); at > 0 {
		return at
	}
	at, err := readLockedLogStart(s.config.ConnectionSettingsFile, s.config.LogReadStart)
	if err != nil {
		return math.MaxInt64 // Unreadable locks must never expose earlier records.
	}
	if at > 0 {
		s.logReadFloor.CompareAndSwap(0, at)
	}
	return at
}

func (s *dashboardService) clampLogWindow(start, end int64) (int64, int64) {
	start = max(start, s.logReadStart())
	if end > 0 && start > end {
		start = end
	}
	return start, end
}

func (s *dashboardService) refreshDashboardLogFloor() {
	floor := s.logReadStart()
	if previous := s.dashboardFloor.Swap(floor); previous != floor && s.dashboardCache != nil {
		s.dashboardCache.Invalidate()
	}
}

func (s *dashboardService) clampLogTimeRange(window TimeRange) TimeRange {
	start, _ := s.clampLogWindow(unixBoundary(window.Start), unixBoundary(window.End))
	if start > unixBoundary(window.Start) {
		window.Start = time.Unix(start, 0).In(window.End.Location())
	}
	return window
}
