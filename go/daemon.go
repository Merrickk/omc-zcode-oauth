package main

import (
	"os"
	"strings"
	"sync"
	"time"
)

var daemonOnce sync.Once

const (
	autoClaimFirstDelay      = 20 * time.Second
	autoClaimDefaultInterval = 10 * time.Minute
	autoClaimAccountGap      = 3 * time.Second
)

// startAutoClaimDaemon starts a background daemon that periodically reports
// activation events and auto-claims gift plans for every ZCode account. The
// interval and on/off switch come from plugin configuration and are re-read on
// every round, so a live reconfigure takes effect without a restart.
func startAutoClaimDaemon(dir string) {
	if dir == "" {
		return
	}
	daemonOnce.Do(func() {
		go func() {
			time.Sleep(autoClaimFirstDelay)
			runAllAutoClaim(dir)

			for {
				interval := time.Duration(getConfig().AutoClaimIntervalMinutes) * time.Minute
				if interval <= 0 {
					interval = autoClaimDefaultInterval
				}
				time.Sleep(interval)
				runAllAutoClaim(dir)
			}
		}()
	})
}

// runAllAutoClaim inspects the credential directory, reports activation events,
// and claims any available gift plans for all ZCode accounts.
func runAllAutoClaim(dir string) {
	if dir == "" || !getConfig().AutoClaim {
		return
	}
	runAutoClaimAll(dir)
}

// runAutoClaimAll runs one claim round for every ZCode credential in dir and
// returns each account's result. It is shared by the background daemon and the
// authenticated /auto-all management route.
func runAutoClaimAll(dir string) []autoClaimResult {
	if dir == "" {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var results []autoClaimResult
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		if !strings.HasPrefix(e.Name(), "zcode-") && !strings.Contains(e.Name(), "zcode") {
			continue
		}
		name := e.Name()
		if autoClaimCoolingDown(name, time.Now()) {
			results = append(results, autoClaimResult{Auth: name, Skipped: true, Message: "冷却中"})
			continue
		}
		result := func() autoClaimResult {
			unlock := claimLock(name)
			defer unlock()
			return autoClaim(claimSender(), dir, autoClaimRequest{
				Auth:     name,
				Activate: true,
			})
		}()
		results = append(results, result)
		if !result.Claimed && !result.Skipped {
			if until := claimCooldownUntil(result.Code, result.NextClaimAt, time.Now()); until.After(time.Now()) {
				setAutoClaimCooldown(name, until)
			}
		}
		// Smooth pause between accounts to respect vendor rate limits.
		time.Sleep(autoClaimAccountGap)
	}
	return results
}
