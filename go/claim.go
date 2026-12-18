package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Claim flow against the ZCode billing API, mirroring the vendor client:
// preview lists claimable plans, claim spends an Aliyun captcha token that a
// panel-side widget produces, and the activation event report plays the
// client-presence role the official app plays before a claim can succeed.

const (
	billingPreviewURL = zcodeRoot + "/api/v1/zcode-plan/billing/preview"
	billingClaimURL   = zcodeRoot + "/api/v1/zcode-plan/billing/claim"
	balanceURL        = zcodeRoot + "/api/v1/zcode-plan/billing/balance"
	clientConfigsURL  = zcodeRoot + "/api/v1/client/configs"
	eventReportURL    = zcodeRoot + "/api/v1/event/report"
	marketingTouchURL = zcodeRoot + "/api/v1/marketing/touch"
)

type claimGrant struct {
	Name   string  `json:"name"`
	Units  float64 `json:"units"`
	Period string  `json:"period"`
}

type claimPlan struct {
	PlanID      string       `json:"plan_id"`
	Name        string       `json:"name"`
	Description string       `json:"description"`
	Priority    int64        `json:"priority"`
	GrantItems  []claimGrant `json:"grant_items"`
	Grants      []string     `json:"grants"`
}

type captchaConfig struct {
	Enabled bool   `json:"enabled"`
	Region  string `json:"region"`
	Prefix  string `json:"prefix"`
	SceneID string `json:"scene_id"`
}

type claimOutcome struct {
	PlanID      string `json:"plan_id"`
	PlanName    string `json:"plan_name"`
	Claimed     bool   `json:"claimed"`
	Code        string `json:"code,omitempty"`
	Message     string `json:"message,omitempty"`
	NextClaimAt int64  `json:"next_claim_at,omitempty"`
	ServerTime  int64  `json:"server_time,omitempty"`
	StartsAt    int64  `json:"starts_at,omitempty"`
	EndsAt      int64  `json:"ends_at,omitempty"`
}

// claimError is a vendor rejection with its business code; code 1005 carries
// the plan's end time so a caller knows when the next claim window opens.
type claimError struct {
	Code    string
	Message string
	NextAt  int64
}

func (e *claimError) Error() string { return e.Message }

func claimFailureMessage(code string, msg string) string {
	var base string
	switch code {
	case "1001":
		base = "套餐不存在"
	case "1002":
		base = "活动已结束或未到领取时间"
	case "1003":
		base = "已领取过该套餐（已生效）"
	case "1004":
		base = "当前账号暂不满足该套餐的领取条件"
	case "1005":
		base = "今日领取名额已用完"
	case "3001":
		base = "参数错误，请刷新重试"
	case "3007":
		base = "验证码校验失败，请重试"
	case "401":
		base = "登录已失效，请重新登录"
	default:
		base = "领取失败"
	}
	if msg != "" {
		return base + " (" + msg + ")"
	}
	return base
}

func claimErrorFrom(err error) error {
	var api *apiError
	if !errors.As(err, &api) {
		return err
	}
	e := &claimError{Code: api.Code, Message: claimFailureMessage(api.Code, api.Message)}
	if e.Code == "1005" && len(api.Raw) > 0 {
		// The vendor carries the plan end time under data.plan.ends_at (seconds);
		// surface it as milliseconds so callers know when the next claim window
		// opens instead of retrying into a spent quota.
		var doc struct {
			Data struct {
				Plan struct {
					EndsAt number `json:"ends_at"`
				} `json:"plan"`
			} `json:"data"`
		}
		if json.Unmarshal(api.Raw, &doc) == nil && doc.Data.Plan.EndsAt.Known && doc.Data.Plan.EndsAt.Value > 0 {
			e.NextAt = int64(doc.Data.Plan.EndsAt.Value * 1000)
		}
	}
	return e
}

// billingHeaders raises apiCall's minimal header set to what the billing and
// event endpoints expect from the official client.
func billingHeaders(token string) http.Header {
	requestID, err := randomUUID()
	if err != nil {
		requestID = ""
	}
	h := http.Header{
		"Content-Type":        {"application/json"},
		"Accept":              {"application/json"},
		"User-Agent":          {"ZCode/" + getConfig().AppVersion},
		"HTTP-Referer":        {zcodeRoot},
		"X-Title":             {"Z Code@electron"},
		"X-ZCode-App-Version": {getConfig().AppVersion},
		"X-Platform":          {zcodePlatform()},
		"X-Release-Channel":   {"stable"},
		"X-Client-Language":   {"zh-CN"},
		"X-Client-Timezone":   {clientTimezone()},
		"X-Os-Category":       {osCategory()},
		"X-Os-Version":        {osRelease()},
	}
	if requestID != "" {
		h.Set("x-request-id", requestID)
		h.Set("X-Request-Id", requestID)
	}
	if token != "" {
		h.Set("Authorization", "Bearer "+token)
	}
	return h
}

func osCategory() string {
	switch runtime.GOOS {
	case "darwin":
		return "macos"
	case "windows":
		return "windows"
	default:
		return "linux"
	}
}

// previewPlans lists what the account can claim. The vendor has shipped both a
// wrapped object and a bare array here, and it types numbers as either JSON
// numbers or strings, so every field is read through the tolerant helpers below
// rather than a fixed struct: one mismatched field would otherwise fail the
// whole document and hide a perfectly usable plan list.
func previewPlans(sender httpSender, c credential) ([]claimPlan, error) {
	if c.JWT == "" {
		return nil, errors.New("ZCode sign-in required")
	}
	target := billingPreviewURL + "?" + url.Values{
		"app_version": {getConfig().AppVersion},
		"platform":    {zcodePlatform()},
	}.Encode()
	data, body, err := apiCallEnvelope(sender, "GET", target, "Bearer "+c.JWT, c.Device, billingHeaders(c.JWT), nil)
	if err == nil {
		if plans, _ := plansFromRaw(payloadOrEnvelope(data, body)); len(plans) > 0 {
			return plans, nil
		}
	}
	// Fallback to marketing channel (matching zcode-switch v1.7.1)
	if mplans, _ := previewFromMarketing(sender, c); len(mplans) > 0 {
		return mplans, nil
	}
	if err != nil {
		return nil, err
	}
	return plansFromRaw(payloadOrEnvelope(data, body))
}

// claimablePlans lists plans the account may still claim. The vendor's
// billing/preview omits plans already active on the account (a claimed reward
// disappears from preview while it remains in billing/balance), so callers
// that need to tell "already claimed" from "nothing available" must combine
// preview with the active plans in balance.
func claimablePlans(sender httpSender, c credential) ([]claimPlan, error) {
	return previewPlans(sender, c)
}

func previewFromMarketing(sender httpSender, c credential) ([]claimPlan, error) {
	data, body, err := apiCallEnvelope(sender, "GET", marketingTouchURL, "Bearer "+c.JWT, c.Device, billingHeaders(c.JWT), nil)
	if err != nil {
		return nil, nil
	}
	var root any
	raw := payloadOrEnvelope(data, body)
	if json.Unmarshal(raw, &root) != nil {
		return nil, nil
	}
	var found []claimPlan
	seen := map[string]bool{}
	add := func(raw []byte) bool {
		parsed, _ := plansFromRaw(raw)
		added := false
		for _, p := range parsed {
			if p.PlanID != "" && !seen[p.PlanID] {
				seen[p.PlanID] = true
				found = append(found, p)
				added = true
			}
		}
		return added
	}
	var walk func(any)
	walk = func(v any) {
		switch node := v.(type) {
		case map[string]any:
			// The marketing touch payload has shipped zcode_plan as either an
			// object or a JSON-encoded string, and as a bare plan object.
			if raw, ok := node["zcode_plan"]; ok {
				switch zp := raw.(type) {
				case map[string]any:
					if b, err := json.Marshal(zp); err == nil && add(b) {
						return
					}
				case string:
					if add([]byte(zp)) {
						return
					}
				}
			}
			if pid, ok := node["plan_id"].(string); ok && pid != "" {
				if b, err := json.Marshal(node); err == nil && add(b) {
					return
				}
			}
			for _, val := range node {
				walk(val)
			}
		case []any:
			for _, item := range node {
				walk(item)
			}
		}
	}
	walk(root)
	return found, nil
}

func plansFromRaw(raw json.RawMessage) ([]claimPlan, error) {
	// A bare plan object (as carried under zcode_plan in the marketing payload)
	// is a one-element list rather than an envelope with no plans.
	var single map[string]json.RawMessage
	if json.Unmarshal(raw, &single) == nil {
		if id := firstNonEmpty(rawText(single["plan_id"]), rawText(single["planId"])); id != "" {
			if _, hasPlans := single["plans"]; !hasPlans {
				return buildClaimPlans([]map[string]json.RawMessage{single}), nil
			}
		}
	}
	entries, err := planEntries(raw)
	if err != nil {
		return nil, err
	}
	return buildClaimPlans(entries), nil
}

func buildClaimPlans(entries []map[string]json.RawMessage) []claimPlan {
	plans := make([]claimPlan, 0, len(entries))
	for _, entry := range entries {
		id := firstNonEmpty(rawText(entry["plan_id"]), rawText(entry["planId"]))
		if id == "" {
			continue
		}
		plan := claimPlan{
			PlanID:      id,
			Name:        rawText(entry["name"]),
			Description: rawText(entry["description"]),
			Priority:    rawInt(entry["priority"]),
			GrantItems:  []claimGrant{},
			Grants:      []string{},
		}
		for _, item := range rawList(entry["entitlements"]) {
			if !strings.EqualFold(rawText(item["meter"]), "model_usage") {
				continue
			}
			if !strings.EqualFold(rawText(item["unit_type"]), "token") && !strings.EqualFold(rawText(item["unitType"]), "token") {
				continue
			}
			name := firstNonEmpty(rawText(item["show_name"]), rawText(item["showName"]))
			if name == "" {
				continue
			}
			period := rawText(item["period"])
			if period == "" {
				period = "one_time"
			}
			plan.GrantItems = append(plan.GrantItems, claimGrant{
				Name:   name,
				Units:  rawFloat(firstNonNil(item["grant_units"], item["grantUnits"])),
				Period: period,
			})
		}
		plans = append(plans, plan)
	}
	// Highest priority first, then a stable plan id order, matching the
	// vendor client so auto-claim picks the same plan a user would.
	sort.SliceStable(plans, func(i, j int) bool {
		if plans[i].Priority != plans[j].Priority {
			return plans[i].Priority > plans[j].Priority
		}
		return plans[i].PlanID < plans[j].PlanID
	})
	return plans
}

// planEntries finds the claimable plans in a preview document. The payload has
// been seen inside "data", inside "result", and at the top level. When the
// vendor answers code 0 without any plan array (e.g. `{"code":0,"msg":"","logid":"..."}`),
// that indicates the account currently has no claimable plans, which is a normal
// empty list rather than an error.
func planEntries(raw json.RawMessage) ([]map[string]json.RawMessage, error) {
	if entries := planListAt(raw); entries != nil {
		return entries, nil
	}
	// Check if this is an empty successful response from the vendor
	var envelope map[string]json.RawMessage
	if json.Unmarshal(raw, &envelope) == nil {
		codeStr := rawText(envelope["code"])
		if codeStr == "0" || codeStr == "200" || (codeStr == "" && len(envelope) > 0) {
			// Vendor returned a success envelope with no plans
			return []map[string]json.RawMessage{}, nil
		}
	}
	return nil, fmt.Errorf("invalid claim preview response: %s", rawSnippet(raw))
}

// payloadOrEnvelope prefers a non-empty "data" payload and falls back to the
// whole response when the endpoint answered without one.
func payloadOrEnvelope(data, body json.RawMessage) json.RawMessage {
	if text := strings.TrimSpace(string(data)); text != "" && text != "null" {
		return data
	}
	return body
}

func planListAt(raw json.RawMessage) []map[string]json.RawMessage {
	if text := strings.TrimSpace(string(raw)); text == "" || text == "null" {
		return nil
	}
	if list := objectList(raw); list != nil {
		return list
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil {
		return nil
	}
	for _, key := range []string{"plans", "plan_list", "planList", "items", "list"} {
		if list := objectList(object[key]); list != nil {
			return list
		}
	}
	for _, key := range []string{"data", "result", "payload"} {
		if nested, ok := object[key]; ok {
			if list := planListAt(nested); list != nil {
				return list
			}
		}
	}
	return nil
}

func objectList(raw json.RawMessage) []map[string]json.RawMessage {
	var list []map[string]json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &list) != nil {
		return nil
	}
	return list
}

func rawList(raw json.RawMessage) []map[string]json.RawMessage {
	return objectList(raw)
}

// rawText returns a trimmed string for a JSON string, number or bool field.
func rawText(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.TrimSpace(s)
	}
	var n json.Number
	if json.Unmarshal(raw, &n) == nil {
		return strings.TrimSpace(n.String())
	}
	var b bool
	if json.Unmarshal(raw, &b) == nil {
		if b {
			return "true"
		}
		return "false"
	}
	return ""
}

// rawFloat accepts a JSON number or a numeric string.
func rawFloat(raw json.RawMessage) float64 {
	if text := rawText(raw); text != "" {
		if value, err := strconv.ParseFloat(text, 64); err == nil {
			return value
		}
	}
	return 0
}

func rawInt(raw json.RawMessage) int64 {
	return int64(rawFloat(raw))
}

func rawBool(raw json.RawMessage) bool {
	if text := rawText(raw); text != "" {
		value, err := strconv.ParseBool(text)
		return err == nil && value
	}
	return false
}

func firstNonNil(values ...json.RawMessage) json.RawMessage {
	for _, value := range values {
		if len(value) > 0 && string(value) != "null" {
			return value
		}
	}
	return nil
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

// rawSnippet keeps an unparsable upstream body short and on one line so the
// caller can see what the vendor actually answered.
func rawSnippet(raw json.RawMessage) string {
	text := strings.Join(strings.Fields(string(raw)), " ")
	if len(text) > 200 {
		text = text[:200] + "…"
	}
	if text == "" {
		text = "empty body"
	}
	return text
}

// previewPlansDocument parses one preview document; the senders below keep the
// parsing rules testable without a fake host.
func previewPlansDocument(raw []byte) ([]claimPlan, error) {
	return plansFromRaw(json.RawMessage(raw))
}

func captchaConfigDocument(raw []byte) (captchaConfig, error) {
	return captchaConfigFromRaw(json.RawMessage(raw))
}

func fetchCaptchaConfig(sender httpSender) (captchaConfig, error) {
	var out captchaConfig
	target := clientConfigsURL + "?" + url.Values{
		"app_version": {getConfig().AppVersion},
		"platform":    {zcodePlatform()},
	}.Encode()
	data, body, err := apiCallEnvelope(sender, "GET", target, "", "", billingHeaders(""), nil)
	if err != nil {
		return out, err
	}
	return captchaConfigFromRaw(payloadOrEnvelope(data, body))
}

func captchaConfigFromRaw(raw json.RawMessage) (captchaConfig, error) {
	var out captchaConfig
	var doc map[string]json.RawMessage
	if json.Unmarshal(raw, &doc) != nil {
		return out, fmt.Errorf("invalid captcha configuration response: %s", rawSnippet(raw))
	}
	var configs map[string]json.RawMessage
	_ = json.Unmarshal(doc["configs"], &configs)
	var captcha map[string]json.RawMessage
	_ = json.Unmarshal(configs["captcha"], &captcha)
	if captcha == nil {
		// A configuration without the block is a valid answer: the feature is off.
		return out, nil
	}
	return captchaConfig{
		Enabled: rawBool(captcha["enabled"]),
		Region:  rawText(captcha["region"]),
		Prefix:  rawText(captcha["prefix"]),
		SceneID: firstNonEmpty(rawText(captcha["sceneId"]), rawText(captcha["scene_id"])),
	}, nil
}

func submitClaim(sender httpSender, c credential, planID, captchaParam, captchaRegion string) (claimOutcome, error) {
	out := claimOutcome{PlanID: planID, Claimed: false}
	if c.JWT == "" {
		return out, errors.New("ZCode sign-in required")
	}
	if strings.TrimSpace(captchaParam) == "" {
		return out, errors.New("captcha verification parameter is required")
	}
	headers := billingHeaders(c.JWT)
	headers.Set("X-Aliyun-Captcha-Verify-Param", strings.TrimSpace(captchaParam))
	if strings.TrimSpace(captchaRegion) != "" {
		headers.Set("X-Aliyun-Captcha-Verify-Region", strings.TrimSpace(captchaRegion))
	}
	data, err := apiCall(sender, "POST", billingClaimURL, "Bearer "+c.JWT, c.Device, headers, map[string]string{"plan_id": planID})
	if err != nil {
		cerr := claimErrorFrom(err)
		if ce, ok := cerr.(*claimError); ok {
			out.Code = ce.Code
			out.Message = ce.Message
			out.NextClaimAt = ce.NextAt
		} else {
			out.Message = cerr.Error()
		}
		return out, err
	}
	out.Claimed = true
	out.ServerTime, out.StartsAt, out.EndsAt = claimTimesFromRaw(data)
	return out, nil
}

// claimTimesFromRaw reads the vendor's server clock and plan window from a
// successful claim payload. Values are seconds upstream and milliseconds in
// the response so callers can compare them with time.Now().
func claimTimesFromRaw(raw json.RawMessage) (serverTime, startsAt, endsAt int64) {
	var doc struct {
		ServerTime number `json:"server_time"`
		Plan       struct {
			StartsAt number `json:"starts_at"`
			EndsAt   number `json:"ends_at"`
		} `json:"plan"`
	}
	if len(raw) == 0 || json.Unmarshal(raw, &doc) != nil {
		return 0, 0, 0
	}
	ms := func(n number) int64 {
		if !n.Known || n.Value <= 0 {
			return 0
		}
		return int64(n.Value * 1000)
	}
	return ms(doc.ServerTime), ms(doc.Plan.StartsAt), ms(doc.Plan.EndsAt)
}

// claimCooldownUntil computes when an account may be claimed again based on
// the vendor's business code. Code 1005 (daily claim quota spent) uses the
// plan's ends_at carried in the response; other business rejections rest for an
// hour, while transport failures retry on the next round.
func claimCooldownUntil(code string, nextAt int64, now time.Time) time.Time {
	if code == "1005" && nextAt > 0 {
		return time.UnixMilli(nextAt)
	}
	switch code {
	case "1001", "1002", "1003", "1004", "1005", "3001", "3007", "401":
		return now.Add(time.Hour)
	}
	return now
}

// claimPlanName resolves a display name from the preview list so the outcome
// can echo what the vendor calls the plan without a second claim request.
func claimPlanName(sender httpSender, c credential, planID string) string {
	plans, err := previewPlans(sender, c)
	if err != nil {
		return ""
	}
	for _, p := range plans {
		if p.PlanID == planID {
			return p.Name
		}
	}
	return ""
}

// reportActivationEvents replays the two presence events the official client
// emits; a plan becomes claimable only after the account looks active.
func reportActivationEvents(sender httpSender, c credential) error {
	if c.JWT == "" {
		return errors.New("ZCode sign-in required")
	}
	uid := strings.TrimSpace(c.UID)
	if uid == "" {
		uid = jwtUserID(c.JWT)
	}
	if uid == "" {
		return errors.New("account has no user identity")
	}
	device := strings.TrimSpace(c.Device)
	if device == "" {
		var err error
		device, err = randomUUID()
		if err != nil {
			return err
		}
	}
	for _, element := range []string{"app_launch", "app_daily_active"} {
		eventID, err := randomUUID()
		if err != nil {
			return err
		}
		body := map[string]any{
			"event_id":           eventID,
			"client_timezone":    clientTimezone(),
			"client_language":    "zh-CN",
			"element_name":       element,
			"event_region":       "app",
			"event_type":         "view",
			"event_text":         "",
			"event_extra_detail": map[string]any{},
			"user_id":            uid,
			"screen_resolution":  "2560x1440",
			"app_version":        getConfig().AppVersion,
			"device_os_category": osCategory(),
			"device_os_version":  osRelease(),
			"device_mid":         device,
			"mac_id":             "",
			"marketing_params":   "{}",
		}
		if _, err := apiCall(sender, "POST", eventReportURL, "", device, billingHeaders(""), body); err != nil {
			return err
		}
	}
	return nil
}

// activePlanIDs returns the plan identifiers currently active on the account
// from billing/balance. Used to distinguish an already-claimed reward from an
// empty campaign and to avoid re-claiming a plan the account already holds.
func activePlanIDs(sender httpSender, c credential) map[string]bool {
	out := map[string]bool{}
	bal, err := fetchBalance(sender, c)
	if err != nil {
		return out
	}
	for _, p := range bal.Plans {
		if id := strings.TrimSpace(string(p.PlanID)); id != "" {
			out[id] = true
		}
	}
	return out
}
