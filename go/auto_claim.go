package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"
)

type autoClaimRequest struct {
	Auth          string `json:"auth"`
	PlanID        string `json:"plan_id"`
	Activate      bool   `json:"activate"`
	CaptchaRegion string `json:"captcha_region"`
}

type autoClaimResult struct {
	Auth           string `json:"auth"`
	PlanID         string `json:"plan_id"`
	PlanName       string `json:"plan_name,omitempty"`
	Solved         bool   `json:"solved"`
	Claimed        bool   `json:"claimed"`
	AlreadyClaimed bool   `json:"already_claimed,omitempty"`
	Skipped        bool   `json:"skipped,omitempty"`
	Code           string `json:"code,omitempty"`
	Message        string `json:"message,omitempty"`
	NextClaimAt    int64  `json:"next_claim_at,omitempty"`
}

// solveCaptchaFn is a seam so tests can exercise autoClaim without launching
// Chromium. Production always uses the embedded solver.
var solveCaptchaFn = runBuiltinCaptchaSolver

const (
	autoClaimPerAccountCap = 5
	autoClaimPlanGap       = 1200 * time.Millisecond
)

// autoClaim resolves claimable plans for one credential, solves the Aliyun
// captcha in-process, and submits claims. Without an explicit PlanID it walks
// the vendor preview list (highest priority first) and claims up to five plans
// per round, re-querying after each success, matching the desktop client.
func autoClaim(sender httpSender, dir string, req autoClaimRequest) autoClaimResult {
	result := autoClaimResult{Auth: req.Auth, PlanID: req.PlanID}
	name := strings.TrimSpace(req.Auth)
	c, err := claimCredential(dir, name)
	if err != nil {
		result.Message = err.Error()
		return result
	}
	c, err = credentialWithVirtualDevice(dir, name, c)
	if err != nil {
		result.Message = err.Error()
		return result
	}

	// Report activation presence BEFORE checking plans, matching zcode-switch's
	// claim_refresh: without the presence events the vendor often answers with
	// an empty plan list.
	if req.Activate {
		if err := reportActivationEvents(sender, c); err != nil {
			result.Message = "activation failed: " + err.Error()
			return result
		}
	}

	explicitPlan := strings.TrimSpace(req.PlanID)
	var cfg captchaConfig
	captchaReady := false
	loadCaptcha := func() error {
		if captchaReady {
			return nil
		}
		var err error
		cfg, err = fetchCaptchaConfig(sender)
		if err != nil {
			return err
		}
		captchaReady = true
		return nil
	}
	region := strings.TrimSpace(req.CaptchaRegion)
	claimedAny := false
	for attempt := 0; attempt < autoClaimPerAccountCap; attempt++ {
		planID := explicitPlan
		planName := ""
		if planID == "" {
			plans, err := previewPlans(sender, c)
			if err != nil {
				if !claimedAny {
					result.Message = "preview failed: " + err.Error()
					return result
				}
				break
			}
			if len(plans) == 0 {
				break
			}
			planID = plans[0].PlanID
			planName = plans[0].Name
		}
		result.PlanID = planID
		if planName != "" {
			result.PlanName = planName
		}

		if err := loadCaptcha(); err != nil {
			result.Message = err.Error()
			return result
		}
		solveRegion := region
		if solveRegion == "" {
			solveRegion = cfg.Region
		}
		if solveRegion == "" {
			solveRegion = "cn"
		}
		param, err := solveCaptchaFn(cfg.SceneID, cfg.Prefix, solveRegion)
		if err != nil {
			if !claimedAny {
				result.Message = err.Error()
				return result
			}
			break
		}
		result.Solved = true

		outcome, err := submitClaim(sender, c, planID, param, solveRegion)
		if outcome.PlanName != "" {
			result.PlanName = outcome.PlanName
		}
		if err != nil || !outcome.Claimed {
			result.Code = outcome.Code
			result.Message = outcome.Message
			result.NextClaimAt = outcome.NextClaimAt
			if result.Message == "" && err != nil {
				result.Message = err.Error()
			}
			if claimedAny {
				// Keep the earlier success visible; record why the loop stopped.
				result.Message = "已领取，后续套餐停止: " + result.Message
			}
			break
		}
		claimedAny = true
		result.Claimed = true
		result.Code = ""
		result.Message = ""
		result.NextClaimAt = outcome.NextClaimAt
		if explicitPlan != "" {
			break
		}
		time.Sleep(autoClaimPlanGap)
	}
	if !claimedAny {
		// billing/preview omits plans already active on the account, so an empty
		// preview is not the same as "no campaign". Check billing/balance: an
		// active plan means the reward was already claimed earlier.
		if active := activePlanIDs(sender, c); len(active) > 0 {
			for id := range active {
				result.PlanID = id
				break
			}
			result.AlreadyClaimed = true
			result.Skipped = true
			result.Message = "已领取过该套餐（已生效）"
			return result
		}
		result.Skipped = result.Message == ""
		if result.Skipped {
			result.Message = "没有待领取的套餐"
		}
	}
	return result
}

func decodeAutoClaimBody(raw []byte) (autoClaimRequest, error) {
	var body autoClaimRequest
	if len(raw) == 0 {
		return body, errors.New("empty body")
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return body, err
	}
	if strings.TrimSpace(body.Auth) == "" {
		return body, errors.New("auth is required")
	}
	return body, nil
}

// autoClaimCooldown is the process-wide per-credential cooldown used by the
// background daemon. It is intentionally separate from claimLock: the lock
// serializes in-flight work, the cooldown stops a spent daily quota from being
// hammered every round.
var autoClaimCooldown = struct {
	sync.Mutex
	until map[string]time.Time
}{until: map[string]time.Time{}}

func autoClaimCoolingDown(name string, now time.Time) bool {
	autoClaimCooldown.Lock()
	defer autoClaimCooldown.Unlock()
	until, ok := autoClaimCooldown.until[name]
	if !ok {
		return false
	}
	if !now.Before(until) {
		delete(autoClaimCooldown.until, name)
		return false
	}
	return true
}

func autoClaimCooldownSnapshot() map[string]int64 {
	autoClaimCooldown.Lock()
	defer autoClaimCooldown.Unlock()
	now := time.Now()
	out := map[string]int64{}
	for name, until := range autoClaimCooldown.until {
		if until.After(now) {
			out[name] = until.UnixMilli()
		}
	}
	return out
}

func setAutoClaimCooldown(name string, until time.Time) {
	autoClaimCooldown.Lock()
	defer autoClaimCooldown.Unlock()
	if until.After(time.Now()) {
		autoClaimCooldown.until[name] = until
	} else {
		delete(autoClaimCooldown.until, name)
	}
}

var _ = http.MethodPost
