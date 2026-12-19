package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func encryptV2ForTest(t *testing.T, key []byte, source, plain string) string {
	t.Helper()
	nonce := make([]byte, 12)
	for i := range nonce {
		nonce[i] = byte(i + 7)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	sealed := gcm.Seal(nil, nonce, []byte(plain), nil)
	ct, tag := sealed[:len(sealed)-16], sealed[len(sealed)-16:]
	sum := sha256.Sum256(key)
	fp := hex.EncodeToString(sum[:12])
	return "enc:v2:" + source + ":" + fp + ":" +
		base64.RawURLEncoding.EncodeToString(nonce) + "." +
		base64.RawURLEncoding.EncodeToString(tag) + "." +
		base64.RawURLEncoding.EncodeToString(ct)
}

func TestZcodeDecryptV2EnvAndFingerprint(t *testing.T) {
	secret := "zcode-credential-fallback:linux:/home/u:user"
	key := sha256.Sum256([]byte(secret))
	enc := encryptV2ForTest(t, key[:], "env", "jwt-v2")
	if got := zcodeDecrypt(enc, secret); got != "jwt-v2" {
		t.Fatalf("v2 env decrypt = %q", got)
	}
	// A wrong fingerprint must be rejected before decryption.
	parts := strings.SplitN(enc, ":", 5)
	parts[3] = strings.Repeat("0", 24)
	if got := zcodeDecrypt(strings.Join(parts, ":"), secret); got != "" {
		t.Fatalf("bad fingerprint accepted: %q", got)
	}
}

func TestZcodeDecryptV2OSKeyringPayload(t *testing.T) {
	key := sha256.Sum256([]byte("os-keyring-secret"))
	enc := encryptV2ForTest(t, key[:], "os", "jwt-os")
	// Exercise only the payload/fingerprint path with the key directly; the OS
	// keyring lookup is environment-dependent.
	got := zcodeDecryptWithKey(enc, "enc:v2:os:", key[:], "")
	if got != "jwt-os" {
		t.Fatalf("v2 os payload decrypt = %q", got)
	}
}

func TestClaimError1005CarriesPlanEndsAt(t *testing.T) {
	raw := []byte(`{"code":1005,"msg":"quota","data":{"plan":{"ends_at":1787900000}}}`)
	err := &apiError{Status: 200, Code: "1005", Message: "quota", Raw: raw}
	ce := claimErrorFrom(err).(*claimError)
	if ce.Code != "1005" || ce.NextAt != 1787900000*1000 {
		t.Fatalf("claimError = %+v", ce)
	}
	if !strings.Contains(ce.Message, "今日领取名额已用完") {
		t.Fatalf("message = %q", ce.Message)
	}
}

func TestClaimTimesFromRaw(t *testing.T) {
	server, start, end := claimTimesFromRaw([]byte(`{"server_time":1787800000,"plan":{"starts_at":1787800100,"ends_at":1787886500}}`))
	if server != 1787800000*1000 || start != 1787800100*1000 || end != 1787886500*1000 {
		t.Fatalf("times = %d %d %d", server, start, end)
	}
}

func TestClaimCooldownUntil(t *testing.T) {
	now := time.Unix(1000, 0)
	if got := claimCooldownUntil("1005", 5000*1000, now); got.UnixMilli() != 5000*1000 {
		t.Fatalf("1005 cooldown = %v", got)
	}
	if got := claimCooldownUntil("1003", 0, now); !got.Equal(now.Add(time.Hour)) {
		t.Fatalf("1003 cooldown = %v", got)
	}
	if got := claimCooldownUntil("", 0, now); !got.Equal(now) {
		t.Fatalf("transport failure cooldown = %v", got)
	}
}

func TestMarketingChannelParsesZcodePlanVariants(t *testing.T) {
	plan := `{"plan_id":"mk-1","name":"Weekend","priority":9,"entitlements":[{"meter":"model_usage","unit_type":"token","show_name":"GLM-5.3","grant_units":500000000,"period":"one_time"}]}`
	quoted, _ := json.Marshal(plan)
	for name, body := range map[string]string{
		"object": `{"data":{"banner":{"zcode_plan":` + plan + `}}}`,
		"string": `{"data":{"popup":{"zcode_plan":` + string(quoted) + `}}}`,
	} {
		sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(body)}, nil
		}}
		plans, err := previewFromMarketing(sender, credential{Site: "zai", JWT: "fixture-jwt", Device: "fixture-device"})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(plans) != 1 || plans[0].PlanID != "mk-1" || plans[0].Name != "Weekend" {
			t.Fatalf("%s: plans = %+v", name, plans)
		}
	}
}

func TestAutoClaimClaimsMultiplePlansAndStopsOn1005(t *testing.T) {
	dir := t.TempDir()
	setAuthDir(dir)
	c := credential{Site: "zai", JWT: "fixture.jwt.token", Device: "fixture-device", UID: "claim-uid"}
	name := "zcode-auto-test.json"
	if err := os.WriteFile(filepath.Join(dir, name), storage(c), 0600); err != nil {
		t.Fatal(err)
	}
	originalSender := claimSender
	originalSolver := solveCaptchaFn
	solveCaptchaFn = func(sceneID, prefix, region string) (string, error) { return "solved-param", nil }
	t.Cleanup(func() {
		claimSender = originalSender
		solveCaptchaFn = originalSolver
	})

	var previewCalls, claimCalls int
	fake := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		switch {
		case strings.Contains(r.URL, "/event/report"):
			return jsonReply(`{}`), nil
		case strings.Contains(r.URL, "/client/configs"):
			return jsonReply(`{"configs":{"captcha":{"enabled":true,"region":"cn","prefix":"p","sceneId":"scene-x"}}}`), nil
		case strings.Contains(r.URL, "/marketing/touch"):
			return jsonReply(`{}`), nil
		case strings.Contains(r.URL, "/billing/preview"):
			previewCalls++
			if previewCalls == 1 {
				return jsonReply(`{"plans":[{"plan_id":"p1","name":"Gift 1","priority":10},{"plan_id":"p2","name":"Gift 2","priority":5}]}`), nil
			}
			if previewCalls == 2 {
				return jsonReply(`{"plans":[{"plan_id":"p2","name":"Gift 2","priority":5}]}`), nil
			}
			return jsonReply(`{"plans":[]}`), nil
		case strings.Contains(r.URL, "/billing/claim"):
			claimCalls++
			if claimCalls == 2 {
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":1005,"msg":"quota","data":{"plan":{"ends_at":1787900000}}}`)}, nil
			}
			return jsonReply(`{"server_time":1787800000,"plan":{"starts_at":1787800100,"ends_at":1787886500}}`), nil
		default:
			t.Fatalf("unexpected request %s", r.URL)
			return pluginapi.HTTPResponse{}, nil
		}
	}}
	claimSender = func() httpSender { return fake }
	out := autoClaim(fake, dir, autoClaimRequest{Auth: name, Activate: true})
	if !out.Claimed || out.Code != "1005" || out.NextClaimAt != 1787900000*1000 {
		t.Fatalf("autoClaim = %+v", out)
	}
	if claimCalls != 2 {
		t.Fatalf("claimCalls = %d, want 2", claimCalls)
	}
}

func TestAutoClaimSkipsWhenPreviewEmpty(t *testing.T) {
	dir := t.TempDir()
	c := credential{Site: "zai", JWT: "fixture.jwt.token", Device: "fixture-device", UID: "claim-uid"}
	name := "zcode-empty-test.json"
	if err := os.WriteFile(filepath.Join(dir, name), storage(c), 0600); err != nil {
		t.Fatal(err)
	}
	fake := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		switch {
		case strings.Contains(r.URL, "/event/report"):
			return jsonReply(`{}`), nil
		case strings.Contains(r.URL, "/billing/preview"):
			return jsonReply(`{"plans":[]}`), nil
		case strings.Contains(r.URL, "/marketing/touch"):
			return jsonReply(`{}`), nil
		case strings.Contains(r.URL, "/billing/balance"):
			return jsonReply(`{"server_time":1797613578,"plans":[],"balances":[]}`), nil
		default:
			t.Fatalf("unexpected request %s", r.URL)
			return pluginapi.HTTPResponse{}, nil
		}
	}}
	out := autoClaim(fake, dir, autoClaimRequest{Auth: name, Activate: true})
	if out.Claimed || !out.Skipped || out.Message == "" {
		t.Fatalf("autoClaim = %+v", out)
	}
	if out.AlreadyClaimed {
		t.Fatalf("empty account must not report already claimed: %+v", out)
	}
}

func TestAutoClaimReportsAlreadyClaimedWhenPreviewEmptyButBalanceActive(t *testing.T) {
	dir := t.TempDir()
	c := credential{Site: "zai", JWT: "fixture.jwt.token", Device: "fixture-device", UID: "claim-uid"}
	name := "zcode-claimed-test.json"
	if err := os.WriteFile(filepath.Join(dir, name), storage(c), 0600); err != nil {
		t.Fatal(err)
	}
	fake := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		switch {
		case strings.Contains(r.URL, "/event/report"):
			return jsonReply(`{}`), nil
		case strings.Contains(r.URL, "/billing/preview"):
			return jsonReply(`{"server_time":1797613578,"plans":[]}`), nil
		case strings.Contains(r.URL, "/marketing/touch"):
			return jsonReply(`{}`), nil
		case strings.Contains(r.URL, "/billing/balance"):
			return jsonReply(`{"server_time":1797613578,"plans":[{"plan_id":"zcode-v3-start-plan-1218-e38c","user_plan_id":"u1","name":"ZCODE WEEKEND BUILD","status":"active","starts_at":1797602083,"ends_at":1797814800}],"balances":[]}`), nil
		default:
			t.Fatalf("unexpected request %s", r.URL)
			return pluginapi.HTTPResponse{}, nil
		}
	}}
	out := autoClaim(fake, dir, autoClaimRequest{Auth: name, Activate: true})
	if !out.AlreadyClaimed || !out.Skipped || out.Claimed || out.PlanID != "zcode-v3-start-plan-1218-e38c" {
		t.Fatalf("autoClaim = %+v", out)
	}
}

func TestAutoAllAndStatusRoutes(t *testing.T) {
	dir := t.TempDir()
	setAuthDir(dir)
	c := credential{Site: "zai", JWT: "fixture.jwt.token", Device: "fixture-device", UID: "claim-uid"}
	name := "zcode-route-test.json"
	if err := os.WriteFile(filepath.Join(dir, name), storage(c), 0600); err != nil {
		t.Fatal(err)
	}
	originalSender := claimSender
	originalSolver := solveCaptchaFn
	solveCaptchaFn = func(sceneID, prefix, region string) (string, error) { return "solved-param", nil }
	t.Cleanup(func() {
		claimSender = originalSender
		solveCaptchaFn = originalSolver
	})
	fake := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		switch {
		case strings.Contains(r.URL, "/event/report"):
			return jsonReply(`{}`), nil
		case strings.Contains(r.URL, "/client/configs"):
			return jsonReply(`{"configs":{"captcha":{"enabled":true,"region":"cn","prefix":"p","sceneId":"scene-x"}}}`), nil
		case strings.Contains(r.URL, "/billing/preview"):
			return jsonReply(`{"plans":[{"plan_id":"p1","name":"Gift","priority":10}]}`), nil
		case strings.Contains(r.URL, "/billing/claim"):
			return jsonReply(`{"server_time":1787800000}`), nil
		default:
			return jsonReply(`{}`), nil
		}
	}}
	claimSender = func() httpSender { return fake }

	call := func(method, path string) (int, map[string]any) {
		raw, _ := json.Marshal(rpcManagement{ManagementRequest: pluginapi.ManagementRequest{Method: method, Path: path}})
		value, err := handleMethod("management.handle", raw)
		if err != nil {
			t.Fatal(err)
		}
		resp := value.(pluginapi.ManagementResponse)
		var out map[string]any
		_ = json.Unmarshal(resp.Body, &out)
		return resp.StatusCode, out
	}
	status, out := call(http.MethodPost, claimAPIPrefix+"/auto-all")
	if status != http.StatusOK || out["results"] == nil {
		t.Fatalf("auto-all failed: status=%d out=%v", status, out)
	}
	results := out["results"].([]any)
	if len(results) != 1 || results[0].(map[string]any)["claimed"] != true {
		t.Fatalf("auto-all results = %v", results)
	}
	status, out = call(http.MethodGet, claimAPIPrefix+"/auto/status")
	if status != http.StatusOK || out["auto_claim"] != true {
		t.Fatalf("auto/status = %d %v", status, out)
	}
}

func TestZcodeDataRootFollowsSettingJSON(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("ZCODE_SWITCH_HOME", "")
	t.Setenv("ZCODE_SWITCH_DATA_ROOT", "")
	t.Setenv("ZCODE_DATA_BASE_DIR", "")
	custom := filepath.Join(home, "custom-data")
	if err := os.MkdirAll(filepath.Join(home, ".zcode", "v2"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".zcode", "v2", "setting.json"), []byte(`{"dataBaseDir":`+`"`+custom+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := zcodeSwitchDataRoot(home); got != custom {
		t.Fatalf("zcodeSwitchDataRoot = %q, want %q", got, custom)
	}
}

var _ = url.QueryEscape

func TestGiftOnlyModelsHiddenWithoutUsableBucket(t *testing.T) {
	catalogCache.Lock()
	catalogCache.value = nil
	catalogCache.at = time.Time{}
	catalogCache.Unlock()
	now := time.Now().Unix()
	sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		switch {
		case strings.Contains(r.URL, "/client/configs"):
			return jsonReply(`{"configs":{"builtin_provider_config_json":"https://config.example.test/builtin.json"}}`), nil
		case strings.Contains(r.URL, "config.example.test"):
			return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"config":{"providerConfigRules":{"providerRules":[{"providerId":"account:zai-start-plan","builtinModelIds":["GLM-5.4","GLM-5.3-Flash"]}]}}}`)}, nil
		case strings.Contains(r.URL, "billing/balance"):
			return jsonReply(`{"server_time":` + fmt.Sprint(now) + `,"plans":[],"balances":[]}`), nil
		default:
			t.Fatalf("unexpected model endpoint %s", r.URL)
			return pluginapi.HTTPResponse{}, nil
		}
	}}
	c := credential{Site: "zai", JWT: "jwt", Device: "device"}
	response, err := modelsForAuth(pluginapi.AuthModelRequest{StorageJSON: storage(c)}, sender)
	if err != nil {
		t.Fatal(err)
	}
	if len(response.Models) != 0 {
		t.Fatalf("gift-only account without bucket advertised models: %+v", response.Models)
	}
}

func TestGiftOnlyModelsIncludeGLM54Bucket(t *testing.T) {
	catalogCache.Lock()
	catalogCache.value = nil
	catalogCache.at = time.Time{}
	catalogCache.Unlock()
	now := time.Now().Unix()
	sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		switch {
		case strings.Contains(r.URL, "/client/configs"):
			return jsonReply(`{"configs":{"builtin_provider_config_json":"https://config.example.test/builtin.json"}}`), nil
		case strings.Contains(r.URL, "config.example.test"):
			return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"config":{"providerConfigRules":{"providerRules":[{"providerId":"account:zai-start-plan","builtinModelIds":["GLM-5.3-Flash"]}]}}}`)}, nil
		case strings.Contains(r.URL, "billing/balance"):
			return jsonReply(`{"server_time":` + fmt.Sprint(now) + `,"plans":[{"plan_id":"p1","user_plan_id":"u1","name":"Gift","status":"active","starts_at":` + fmt.Sprint(now-60) + `,"ends_at":` + fmt.Sprint(now+3600) + `}],"balances":[{"plan_id":"p1","user_plan_id":"u1","capabilities":["model:glm-5.4"],"total_units":100,"used_units":0,"remaining_units":100,"expires_at":` + fmt.Sprint(now+3600) + `}]}`), nil
		default:
			t.Fatalf("unexpected model endpoint %s", r.URL)
			return pluginapi.HTTPResponse{}, nil
		}
	}}
	c := credential{Site: "zai", JWT: "jwt", Device: "device"}
	response, err := modelsForAuth(pluginapi.AuthModelRequest{StorageJSON: storage(c)}, sender)
	if err != nil {
		t.Fatal(err)
	}
	if len(response.Models) != 1 || response.Models[0].ID != "glm-5.4" {
		t.Fatalf("gift-only account did not expose GLM-5.4: %+v", response.Models)
	}
	if response.Models[0].DisplayName != "GLM-5.4" || response.Models[0].ContextLength <= 0 {
		t.Fatalf("GLM-5.4 metadata missing: %+v", response.Models[0])
	}
}

func TestGiftRequestAttemptsUpstreamWhenBucketLagsActivePlan(t *testing.T) {
	setAuthDir(t.TempDir())
	now := time.Now().Unix()
	var calls []string
	sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		calls = append(calls, r.URL)
		if strings.Contains(r.URL, "billing/balance") {
			return jsonReply(`{"server_time":` + fmt.Sprint(now) + `,"plans":[{"plan_id":"p1","user_plan_id":"u1","name":"Gift","status":"active","starts_at":` + fmt.Sprint(now-60) + `,"ends_at":` + fmt.Sprint(now+3600) + `}],"balances":[]}`), nil
		}
		return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"content":[{"type":"text","text":"ok"}]}`)}, nil
	}}
	c := credential{Site: "zai", JWT: "jwt", Device: "device", UID: "lagging-bucket"}
	_, err := execute(pluginapi.ExecutorRequest{AuthID: "lagging-bucket", Model: "glm-5.4", StorageJSON: storage(c), Payload: []byte(`{"model":"glm-5.4","messages":[]}`)}, sender)
	if err != nil {
		t.Fatalf("lagging bucket should attempt upstream: %v", err)
	}
	if len(calls) != 2 || !strings.Contains(calls[1], "/api/v1/zcode-plan/anthropic/v1/messages") {
		t.Fatalf("gift request did not reach upstream: %v", calls)
	}
}
