package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

type riskDingTalkTestTransport func(*http.Request) (*http.Response, error)

func (transport riskDingTalkTestTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

func riskDingTalkTestDestination() riskDingTalkDestination {
	return riskDingTalkDestination{
		Webhook: "https://oapi.dingtalk.com/robot/send?access_token=private-test-token",
		Secret:  "private-test-signing-secret",
	}
}

func riskDingTalkTestMessage() riskNotificationMessage {
	return riskNotificationMessage{Title: "[风险待复核] 测试站 · 2 个账号", Text: "### 风险待复核\n\n账号：#101、#102"}
}

func TestRiskDingTalkDestinationRejectsUntrustedURLsBeforeSending(t *testing.T) {
	var calls atomic.Int32
	client := &http.Client{Transport: riskDingTalkTestTransport(func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		return nil, errors.New("unexpected send")
	})}
	for _, target := range []string{
		"", "http://oapi.dingtalk.com/robot/send?access_token=x",
		"https://oapi.dingtalk.com.evil.test/robot/send?access_token=x",
		"https://oapi.dingtalk.com:8443/robot/send?access_token=x",
		"https://private-test-token@oapi.dingtalk.com/robot/send?access_token=x",
		"https://oapi.dingtalk.com/robot/send?access_token=x#fragment",
		"https://oapi.dingtalk.com/robot/send?access_token=x&access_token=y",
		"https://oapi.dingtalk.com/robot/send?access_token=x&sign=old",
		"https://oapi.dingtalk.com/robot/send?access_token=",
		"https://oapi.dingtalk.com/robot/send?access_token=%0a",
		"https://oapi.dingtalk.com/%72obot/send?access_token=x",
		"https://127.0.0.1/robot/send?access_token=x",
	} {
		t.Run(target, func(t *testing.T) {
			destination := riskDingTalkTestDestination()
			destination.Webhook = target
			receipt := sendRiskDingTalk(t.Context(), destination, riskDingTalkTestMessage(), client, time.Now())
			if receipt.Confirmed || receipt.Retryable || strings.Contains(receipt.Message, "private-test-token") {
				t.Fatalf("invalid destination leaked or was accepted: %+v", receipt)
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("invalid destination caused an outbound request")
	}
}

func TestRiskDingTalkSignedMarkdownUsesRealLocalHTTPAndReceipt(t *testing.T) {
	destination := riskDingTalkTestDestination()
	destination.Keyword = "风控测试"
	destination.AtMobiles = []string{"13800138000", "13900139000", "13800138000"}
	now := time.UnixMilli(1795940000123)
	type capturedRequest struct {
		path, stamp, signature, token, contentType string
		body                                       []byte
	}
	captured := make(chan capturedRequest, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(request.Body)
		captured <- capturedRequest{
			path: request.URL.Path, stamp: request.URL.Query().Get("timestamp"),
			signature: request.URL.Query().Get("sign"), token: request.URL.Query().Get("access_token"),
			contentType: request.Header.Get("Content-Type"), body: body,
		}
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write([]byte(`{"errcode":0,"errmsg":"ok"}`))
	}))
	defer server.Close()
	local, _ := url.Parse(server.URL)
	base := server.Client().Transport
	client := &http.Client{Transport: riskDingTalkTestTransport(func(request *http.Request) (*http.Response, error) {
		if request.URL.Hostname() != "oapi.dingtalk.com" {
			return nil, errors.New("untrusted host")
		}
		copy := request.Clone(request.Context())
		target := *request.URL
		target.Scheme, target.Host = local.Scheme, local.Host
		copy.URL = &target
		return base.RoundTrip(copy)
	})}
	receipt := sendRiskDingTalk(t.Context(), destination, riskDingTalkTestMessage(), client, now)
	if !receipt.Confirmed || receipt.Retryable {
		t.Fatalf("valid local acknowledgement was rejected: %+v", receipt)
	}
	request := <-captured
	stamp := strconv.FormatInt(now.UnixMilli(), 10)
	signature := hmac.New(sha256.New, []byte(destination.Secret))
	_, _ = signature.Write([]byte(stamp + "\n" + destination.Secret))
	expected := base64.StdEncoding.EncodeToString(signature.Sum(nil))
	if request.stamp != stamp || request.signature != expected || request.path != "/robot/send" ||
		request.token != "private-test-token" || !strings.Contains(request.contentType, "application/json") {
		t.Fatal("signature, destination or content type did not match the DingTalk protocol")
	}
	var payload struct {
		Type     string                  `json:"msgtype"`
		Markdown riskNotificationMessage `json:"markdown"`
		At       struct {
			Mobiles []string `json:"atMobiles"`
			All     bool     `json:"isAtAll"`
		} `json:"at"`
	}
	if err := json.Unmarshal(request.body, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Type != "markdown" || payload.Markdown.Title != riskDingTalkTestMessage().Title ||
		!strings.Contains(payload.Markdown.Text, destination.Keyword) ||
		!strings.Contains(payload.Markdown.Text, "@13800138000") ||
		len(payload.At.Mobiles) != 2 || payload.At.All ||
		strings.Contains(string(request.body), destination.Secret) {
		t.Fatalf("Markdown envelope, keyword or reminders were incorrect: %+v", payload)
	}
}

func TestRiskDingTalkOnlyExplicitSuccessfulReceiptIsConfirmed(t *testing.T) {
	for _, test := range []struct {
		body      string
		confirmed bool
	}{
		{`{"errcode":0}`, true}, {`{}`, false}, {`{"errcode":null}`, false},
		{`{"errcode":"0"}`, false}, {`{"errcode":false}`, false}, {`{"errcode":0.0}`, false},
		{`[]`, false}, {`not JSON`, false}, {`{"errcode":0} {}`, false},
		{`{"errcode":310000,"errmsg":"private-test-token"}`, false},
		{strings.Repeat("x", 64*1024+1), false},
	} {
		t.Run(strconv.Itoa(len(test.body))+test.body[:min(30, len(test.body))], func(t *testing.T) {
			client := &http.Client{Transport: riskDingTalkTestTransport(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(test.body)), Header: make(http.Header)}, nil
			})}
			receipt := sendRiskDingTalk(t.Context(), riskDingTalkTestDestination(), riskDingTalkTestMessage(), client, time.Now())
			if receipt.Confirmed != test.confirmed || strings.Contains(receipt.Message, "private-test-token") {
				t.Fatalf("receipt was falsely confirmed or leaked provider content: %+v", receipt)
			}
		})
	}
}

func TestRiskDingTalkRetryClassificationAndSecretSuppression(t *testing.T) {
	for _, test := range []struct {
		status int
		body   string
		retry  bool
	}{
		{429, "", true}, {503, "", true}, {403, "", false},
		{200, `{"errcode":130101}`, true}, {200, `{"errcode":-1}`, true},
		{200, `{"errcode":310000,"errmsg":"private-test-signing-secret"}`, false},
	} {
		t.Run(strconv.Itoa(test.status)+test.body, func(t *testing.T) {
			client := &http.Client{Transport: riskDingTalkTestTransport(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: test.status, Body: io.NopCloser(strings.NewReader(test.body)), Header: make(http.Header)}, nil
			})}
			receipt := sendRiskDingTalk(t.Context(), riskDingTalkTestDestination(), riskDingTalkTestMessage(), client, time.Now())
			if receipt.Confirmed || receipt.Retryable != test.retry || strings.Contains(receipt.Message, "private-test") {
				t.Fatalf("unexpected retry classification or secret disclosure: %+v", receipt)
			}
		})
	}
	client := &http.Client{Transport: riskDingTalkTestTransport(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("private-test-token private-test-signing-secret")
	})}
	receipt := sendRiskDingTalk(t.Context(), riskDingTalkTestDestination(), riskDingTalkTestMessage(), client, time.Now())
	if receipt.Confirmed || !receipt.Retryable || strings.Contains(receipt.Message, "private-test") {
		t.Fatalf("transport error leaked a secret: %+v", receipt)
	}
}

func TestRiskDingTalkRedirectCannotLeakWebhookOrSignature(t *testing.T) {
	var calls atomic.Int32
	client := &http.Client{Transport: riskDingTalkTestTransport(func(request *http.Request) (*http.Response, error) {
		calls.Add(1)
		return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": []string{"https://example.invalid/collect"}},
			Body: io.NopCloser(strings.NewReader("")), Request: request}, nil
	})}
	receipt := sendRiskDingTalk(t.Context(), riskDingTalkTestDestination(), riskDingTalkTestMessage(), client, time.Now())
	if calls.Load() != 1 || receipt.Confirmed || receipt.Retryable || receipt.Code != 302 {
		t.Fatalf("sender followed a redirect or confirmed it: %+v", receipt)
	}
}

func TestRiskDingTalkBoundsUTF8AndKeepsDeliveryDeadline(t *testing.T) {
	message := riskDingTalkTestMessage()
	message.Text = strings.Repeat("风控账号检测", 5000)
	client := &http.Client{Transport: riskDingTalkTestTransport(func(request *http.Request) (*http.Response, error) {
		deadline, found := request.Context().Deadline()
		if !found || time.Until(deadline) > 10*time.Second {
			t.Error("notification did not have a bounded delivery deadline")
		}
		var payload struct {
			Markdown riskNotificationMessage `json:"markdown"`
		}
		if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
			t.Error(err)
		}
		if !utf8.ValidString(payload.Markdown.Text) || len(payload.Markdown.Text) > 20000 ||
			!strings.Contains(payload.Markdown.Text, "内容已省略") {
			t.Error("message was not safely bounded")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"errcode":0}`)), Header: make(http.Header)}, nil
	})}
	if receipt := sendRiskDingTalk(t.Context(), riskDingTalkTestDestination(), message, client, time.Now()); !receipt.Confirmed {
		t.Fatalf("bounded message failed: %+v", receipt)
	}
}

func TestRiskDingTalkCancellationDoesNotConfirmDelivery(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	client := &http.Client{Transport: riskDingTalkTestTransport(func(request *http.Request) (*http.Response, error) {
		if request.Context().Err() == nil {
			t.Error("sender lost the caller cancellation")
		}
		return nil, context.Canceled
	})}
	receipt := sendRiskDingTalk(ctx, riskDingTalkTestDestination(), riskDingTalkTestMessage(), client, time.Now())
	if receipt.Confirmed || !receipt.Retryable {
		t.Fatalf("cancelled delivery was confirmed: %+v", receipt)
	}
}
