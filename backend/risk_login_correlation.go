package main

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const riskLoginCorrelationWindow = int64(86400)

type riskLoginPatternSample struct {
	AccountAt  int64 `json:"account_at"`
	PeerAt     int64 `json:"peer_at"`
	GapSeconds int64 `json:"gap_seconds"`
}

type riskLoginPattern struct {
	PeerUserID      int64                    `json:"peer_user_id"`
	ClientKey       string                   `json:"client_key"`
	ClientUserAgent string                   `json:"client_user_agent,omitempty"`
	ClosePairs      int                      `json:"close_pairs"`
	DistinctDays    int                      `json:"distinct_days"`
	MinGapSeconds   int64                    `json:"min_gap_seconds"`
	MaxGapSeconds   int64                    `json:"max_gap_seconds"`
	FirstSeen       int64                    `json:"first_seen"`
	LastSeen        int64                    `json:"last_seen"`
	Samples         []riskLoginPatternSample `json:"samples"`
}

type riskLoginCorrelationGroup struct {
	patterns  map[int64][]riskLoginPattern
	truncated map[int64]bool
}

type riskLoginCorrelationObservation struct {
	userID int64
	at     int64
	key    string
}

type riskLoginCorrelationBucket struct {
	ipKey, clientKey, agent string
	observations            []riskLoginCorrelationObservation
}

type riskLoginCorrelationPair struct {
	lowUser, highUser int64
	clientKey, agent  string
	closePairs        int
	days              map[int64]bool
	minGap, maxGap    int64
	firstSeen, last   int64
	samples           [][2]int64
}

func riskLoginClientIdentity(value string) (string, string) {
	agent := strings.TrimSpace(value)
	if len(agent) < 30 || len(agent) > 1024 || !utf8.ValidString(agent) ||
		!strings.HasPrefix(agent, "Mozilla/") ||
		(!strings.Contains(agent, "AppleWebKit/") && !strings.Contains(agent, "Gecko/")) {
		return "", ""
	}
	for _, r := range agent {
		if unicode.IsControl(r) {
			return "", ""
		}
	}
	lower := strings.ToLower(agent)
	for _, machine := range []string{"bot", "crawler", "spider", "httpclient", "curl/", "wget/", "python-requests"} {
		if strings.Contains(lower, machine) {
			return "", ""
		}
	}
	hash := sha256.Sum256([]byte(agent))
	return hex.EncodeToString(hash[:16]), agent
}

// Adjacent observed logins provide bounded, direct pair evidence. This does not
// expand an IP group into every possible pair or assert a physical device.
func riskLoginCorrelations(events []networkEvent, start, end int64) map[string]riskLoginCorrelationGroup {
	buckets := map[string]*riskLoginCorrelationBucket{}
	seen := map[string]bool{}
	observed := map[string]map[int64]map[int64]bool{}
	for _, event := range events {
		if event.Source != networkSourceLogin || event.Result != "success" || event.UserID <= 0 ||
			event.OccurredAt < start || event.OccurredAt >= end ||
			event.Metadata["ip_source"] != "newapi_native_login_audit" {
			continue
		}
		key := networkEventKey(event)
		if seen[key] {
			continue
		}
		seen[key] = true
		ip, class := classifyNetworkIP(event.IP)
		clientKey, agent := riskLoginClientIdentity(event.UserAgent)
		if class != "public" || clientKey == "" {
			continue
		}
		digest := sha256.Sum256([]byte("shared_login_ip:" + ip))
		ipKey := hex.EncodeToString(digest[:8])
		identity := ipKey + ":" + clientKey
		if observed[identity] == nil {
			observed[identity] = map[int64]map[int64]bool{}
		}
		if observed[identity][event.UserID] == nil {
			observed[identity][event.UserID] = map[int64]bool{}
		}
		// Duplicate native rows for one account, client, exit and second do not
		// manufacture additional account switches.
		if observed[identity][event.UserID][event.OccurredAt] {
			continue
		}
		observed[identity][event.UserID][event.OccurredAt] = true
		bucket := buckets[identity]
		if bucket == nil {
			bucket = &riskLoginCorrelationBucket{ipKey: ipKey, clientKey: clientKey, agent: agent}
			buckets[identity] = bucket
		}
		bucket.observations = append(bucket.observations,
			riskLoginCorrelationObservation{userID: event.UserID, at: event.OccurredAt, key: key})
	}
	pairsByIP := map[string]map[[2]int64]map[string]*riskLoginCorrelationPair{}
	for _, bucket := range buckets {
		sort.Slice(bucket.observations, func(i, j int) bool {
			left, right := bucket.observations[i], bucket.observations[j]
			if left.at != right.at {
				return left.at < right.at
			}
			if left.userID != right.userID {
				return left.userID < right.userID
			}
			return left.key < right.key
		})
		for i := 1; i < len(bucket.observations); i++ {
			previous, current := bucket.observations[i-1], bucket.observations[i]
			gap := current.at - previous.at
			if previous.userID == current.userID || gap > riskLoginCorrelationWindow {
				continue
			}
			low, high := previous, current
			if low.userID > high.userID {
				low, high = high, low
			}
			if pairsByIP[bucket.ipKey] == nil {
				pairsByIP[bucket.ipKey] = map[[2]int64]map[string]*riskLoginCorrelationPair{}
			}
			pairKey := [2]int64{low.userID, high.userID}
			if pairsByIP[bucket.ipKey][pairKey] == nil {
				pairsByIP[bucket.ipKey][pairKey] = map[string]*riskLoginCorrelationPair{}
			}
			pair := pairsByIP[bucket.ipKey][pairKey][bucket.clientKey]
			if pair == nil {
				pair = &riskLoginCorrelationPair{
					lowUser: low.userID, highUser: high.userID, clientKey: bucket.clientKey,
					agent: bucket.agent, minGap: gap, firstSeen: previous.at, days: map[int64]bool{},
				}
				pairsByIP[bucket.ipKey][pairKey][bucket.clientKey] = pair
			}
			pair.closePairs++
			pair.days[previous.at/86400] = true
			pair.minGap, pair.maxGap = min(pair.minGap, gap), max(pair.maxGap, gap)
			pair.firstSeen, pair.last = min(pair.firstSeen, previous.at), max(pair.last, current.at)
			if len(pair.samples) < 3 {
				pair.samples = append(pair.samples, [2]int64{low.at, high.at})
			}
		}
	}
	result := map[string]riskLoginCorrelationGroup{}
	for ipKey, pairs := range pairsByIP {
		group := riskLoginCorrelationGroup{patterns: map[int64][]riskLoginPattern{}, truncated: map[int64]bool{}}
		for _, clients := range pairs {
			candidates := make([]*riskLoginCorrelationPair, 0, len(clients))
			for _, pair := range clients {
				candidates = append(candidates, pair)
			}
			sort.Slice(candidates, func(i, j int) bool {
				if candidates[i].closePairs != candidates[j].closePairs {
					return candidates[i].closePairs > candidates[j].closePairs
				}
				if len(candidates[i].days) != len(candidates[j].days) {
					return len(candidates[i].days) > len(candidates[j].days)
				}
				return candidates[i].clientKey < candidates[j].clientKey
			})
			pair := candidates[0]
			for _, userID := range []int64{pair.lowUser, pair.highUser} {
				peerID := pair.highUser
				if userID == pair.highUser {
					peerID = pair.lowUser
				}
				pattern := riskLoginPattern{
					PeerUserID: peerID, ClientKey: pair.clientKey, ClientUserAgent: pair.agent,
					ClosePairs: pair.closePairs, DistinctDays: len(pair.days),
					MinGapSeconds: pair.minGap, MaxGapSeconds: pair.maxGap,
					FirstSeen: pair.firstSeen, LastSeen: pair.last, Samples: []riskLoginPatternSample{},
				}
				for _, sample := range pair.samples {
					accountAt, peerAt := sample[0], sample[1]
					if userID == pair.highUser {
						accountAt, peerAt = peerAt, accountAt
					}
					pattern.Samples = append(pattern.Samples, riskLoginPatternSample{
						AccountAt: accountAt, PeerAt: peerAt, GapSeconds: max(accountAt, peerAt) - min(accountAt, peerAt),
					})
				}
				group.patterns[userID] = append(group.patterns[userID], pattern)
				group.truncated[userID] = group.truncated[userID] || len(candidates) > 1
			}
		}
		for userID, patterns := range group.patterns {
			sort.Slice(patterns, func(i, j int) bool {
				if patterns[i].ClosePairs != patterns[j].ClosePairs {
					return patterns[i].ClosePairs > patterns[j].ClosePairs
				}
				if patterns[i].DistinctDays != patterns[j].DistinctDays {
					return patterns[i].DistinctDays > patterns[j].DistinctDays
				}
				return patterns[i].PeerUserID < patterns[j].PeerUserID
			})
			group.truncated[userID] = group.truncated[userID] || len(patterns) > 5
			group.patterns[userID] = patterns[:min(5, len(patterns))]
		}
		result[ipKey] = group
	}
	return result
}

func riskLoginPatternsSupportSuspected(evidence riskRelatedEvidence, userID int64) bool {
	if evidence.Type != "shared_login_ip" || evidence.Source != networkSourceLogin ||
		userID <= 0 || evidence.TotalUsers < 2 || evidence.Events < 2 {
		return false
	}
	members := map[int64]bool{}
	for _, id := range evidence.UserIDs {
		members[id] = true
	}
	if !members[userID] {
		return false
	}
	for _, pattern := range evidence.LoginPatterns {
		if pattern.PeerUserID <= 0 || pattern.PeerUserID == userID || !members[pattern.PeerUserID] ||
			len(pattern.ClientKey) != 32 || pattern.ClosePairs < 1 || pattern.ClosePairs >= evidence.Events ||
			pattern.DistinctDays < 1 || pattern.DistinctDays > pattern.ClosePairs ||
			pattern.MinGapSeconds < 0 || pattern.MaxGapSeconds < pattern.MinGapSeconds ||
			pattern.MaxGapSeconds > riskLoginCorrelationWindow || pattern.FirstSeen < evidence.FirstSeen ||
			pattern.LastSeen > evidence.LastSeen || pattern.FirstSeen > pattern.LastSeen ||
			len(pattern.Samples) < 1 || len(pattern.Samples) > min(3, pattern.ClosePairs) {
			continue
		}
		if _, err := hex.DecodeString(pattern.ClientKey); err != nil {
			continue
		}
		if pattern.ClientUserAgent != "" {
			if key, _ := riskLoginClientIdentity(pattern.ClientUserAgent); key != pattern.ClientKey {
				continue
			}
		}
		valid, samples := true, map[[2]int64]bool{}
		for _, sample := range pattern.Samples {
			gap := max(sample.AccountAt, sample.PeerAt) - min(sample.AccountAt, sample.PeerAt)
			key := [2]int64{sample.AccountAt, sample.PeerAt}
			if sample.AccountAt <= 0 || sample.PeerAt <= 0 || sample.AccountAt < pattern.FirstSeen ||
				sample.PeerAt < pattern.FirstSeen || sample.AccountAt > pattern.LastSeen ||
				sample.PeerAt > pattern.LastSeen || sample.GapSeconds != gap ||
				gap < pattern.MinGapSeconds || gap > pattern.MaxGapSeconds || samples[key] {
				valid = false
				break
			}
			samples[key] = true
		}
		if valid {
			return true
		}
	}
	return false
}
