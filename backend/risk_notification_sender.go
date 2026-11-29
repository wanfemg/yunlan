package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

type riskNotificationMessage struct {
	Title string `json:"title"`
	Text  string `json:"text"`
}

type riskDingTalkDestination struct {
	Webhook   string
	Secret    string
	Keyword   string
	AtMobiles []string
}

type riskDingTalkReceipt struct {
	Confirmed bool
	Retryable bool
	Code      int64
	Message   string
}

func validateRiskDingTalkDestination(destination riskDingTalkDestination) error {
	invalid := errors.New("钉钉地址须为官方 HTTPS 机器人 Webhook，包含一个有效的 access_token。")
	if len(destination.Webhook) > 2048 {
		return invalid
	}
	target, err := url.Parse(destination.Webhook)
	if err != nil || target.Scheme != "https" || target.User != nil || target.Fragment != "" ||
		!strings.EqualFold(target.Hostname(), "oapi.dingtalk.com") ||
		target.Port() != "" && target.Port() != "443" || target.EscapedPath() != "/robot/send" {
		return invalid
	}
	query, err := url.ParseQuery(target.RawQuery)
	tokens := query["access_token"]
	if err != nil || len(query) != 1 || len(tokens) != 1 || len(tokens[0]) < 1 || len(tokens[0]) > 512 {
		return invalid
	}
	for _, character := range tokens[0] {
		if !(character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' ||
			character >= '0' && character <= '9' || character == '_' || character == '-') {
			return invalid
		}
	}
	if len(destination.Secret) > 512 || !utf8.ValidString(destination.Secret) ||
		strings.TrimSpace(destination.Secret) != destination.Secret || strings.ContainsAny(destination.Secret, "\r\n\x00") {
		return errors.New("钉钉加签密钥格式无效。")
	}
	if !utf8.ValidString(destination.Keyword) || utf8.RuneCountInString(destination.Keyword) > 100 ||
		strings.ContainsAny(destination.Keyword, "\r\n\x00") {
		return errors.New("钉钉关键词须为不超过 100 字的单行文本。")
	}
	if len(destination.AtMobiles) > 20 {
		return errors.New("最多填写 20 个需要提醒的手机号。")
	}
	for _, mobile := range destination.AtMobiles {
		if len(mobile) != 11 || mobile[0] != '1' || mobile[1] < '3' || mobile[1] > '9' {
			return errors.New("提醒手机号须为有效的 11 位手机号。")
		}
		for _, digit := range mobile {
			if digit < '0' || digit > '9' {
				return errors.New("提醒手机号须为有效的 11 位手机号。")
			}
		}
	}
	return nil
}

func riskDingTalkText(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	suffix := "\n\n内容已省略，请查看后台。"
	text = text[:limit-len(suffix)]
	for !utf8.ValidString(text) {
		text = text[:len(text)-1]
	}
	return text + suffix
}

func sendRiskDingTalk(ctx context.Context, destination riskDingTalkDestination,
	message riskNotificationMessage, client *http.Client, now time.Time) riskDingTalkReceipt {
	if err := validateRiskDingTalkDestination(destination); err != nil {
		return riskDingTalkReceipt{Message: err.Error()}
	}
	if !utf8.ValidString(message.Title) || !utf8.ValidString(message.Text) ||
		strings.TrimSpace(message.Title) == "" || strings.TrimSpace(message.Text) == "" ||
		utf8.RuneCountInString(message.Title) > 100 || strings.ContainsAny(message.Title, "\r\n\x00") ||
		strings.ContainsRune(message.Text, 0) {
		return riskDingTalkReceipt{Message: "通知标题或正文格式无效。"}
	}
	message.Text = riskDingTalkText(message.Text, 18000)
	if destination.Keyword != "" && !strings.Contains(message.Text, destination.Keyword) {
		message.Text += "\n\n" + destination.Keyword
	}
	mobiles := make([]string, 0, len(destination.AtMobiles))
	seen := map[string]bool{}
	for _, mobile := range destination.AtMobiles {
		if !seen[mobile] {
			if len(mobiles) == 0 {
				message.Text += "\n\n"
			}
			mobiles = append(mobiles, mobile)
			seen[mobile] = true
			message.Text += " @" + mobile
		}
	}
	payload := struct {
		MessageType string                  `json:"msgtype"`
		Markdown    riskNotificationMessage `json:"markdown"`
		At          struct {
			Mobiles []string `json:"atMobiles"`
			All     bool     `json:"isAtAll"`
		} `json:"at"`
	}{MessageType: "markdown", Markdown: message}
	payload.At.Mobiles = mobiles
	body, err := json.Marshal(payload)
	if err != nil {
		return riskDingTalkReceipt{Message: "通知内容编码失败。"}
	}
	target, _ := url.Parse(destination.Webhook)
	if destination.Secret != "" {
		timestamp := strconv.FormatInt(now.UnixMilli(), 10)
		signature := hmac.New(sha256.New, []byte(destination.Secret))
		_, _ = signature.Write([]byte(timestamp + "\n" + destination.Secret))
		query := target.Query()
		query.Set("timestamp", timestamp)
		query.Set("sign", base64.StdEncoding.EncodeToString(signature.Sum(nil)))
		target.RawQuery = query.Encode()
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(body))
	if err != nil {
		return riskDingTalkReceipt{Message: "钉钉请求创建失败。"}
	}
	request.Header.Set("Content-Type", "application/json;charset=utf-8")
	request.Header.Set("User-Agent", "Yunlan-Risk-Notifications")
	sender := http.Client{Timeout: 10 * time.Second}
	if client != nil {
		sender = *client
		if sender.Timeout == 0 || sender.Timeout > 10*time.Second {
			sender.Timeout = 10 * time.Second
		}
	}
	sender.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := sender.Do(request)
	if err != nil {
		return riskDingTalkReceipt{Retryable: true, Message: "钉钉连接失败，投递结果未确认。"}
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return riskDingTalkReceipt{
			Retryable: response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= 500,
			Code:      int64(response.StatusCode),
			Message:   fmt.Sprintf("钉钉返回 HTTP %d，未确认投递成功。", response.StatusCode),
		}
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, 64*1024+1))
	if err != nil || len(raw) > 64*1024 {
		return riskDingTalkReceipt{Retryable: true, Message: "钉钉回执读取失败，投递结果未确认。"}
	}
	var result struct {
		Code *int64 `json:"errcode"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if decoder.Decode(&result) != nil || decoder.Decode(new(any)) != io.EOF || result.Code == nil {
		return riskDingTalkReceipt{Retryable: true, Message: "钉钉回执格式无效，投递结果未确认。"}
	}
	if *result.Code == 0 {
		return riskDingTalkReceipt{Confirmed: true, Message: "钉钉已确认接收。"}
	}
	return riskDingTalkReceipt{
		Retryable: *result.Code == -1 || *result.Code == 130101,
		Code:      *result.Code,
		Message:   fmt.Sprintf("钉钉拒绝消息（错误码 %d），未确认投递成功。", *result.Code),
	}
}
