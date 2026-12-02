package firewall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/step-security/dev-machine-guard/internal/telemetry"
)

const (
	actionInstall   = "install"
	actionUninstall = "uninstall"
)

// latestResponse is latest-firewall's 200 body: only its action is used.
// The firewall installed is always the zip bundled with this DMG version.
type latestResponse struct {
	Action string `json:"action"`
}

// fetchLatest asks latest-firewall what this device should run. It fails
// closed: only an explicit 200 answer is acted on (its action, install or
// uninstall). A nil response comes with the outcome to return: not
// available (400, 404 or 501: the backend does not serve the Windows
// firewall here; one line, no report) or failed (any other status, a
// network error or an unreadable body; reported). Neither installs.
func (m *Manager) fetchLatest(ctx context.Context) (*latestResponse, Outcome) {
	q := url.Values{}
	q.Set("os", "windows")
	q.Set("arch", m.Arch)
	q.Set("format", "zip")
	if m.LagBehind > 0 || m.CooldownHours > 0 {
		q.Set("lag_behind", fmt.Sprint(m.LagBehind))
		q.Set("cooldown_hours", fmt.Sprint(m.CooldownHours))
	}
	// The device id selects the per-device override of the removal feature;
	// without one only the tenant default applies.
	if id := m.DeviceID(); id != "" {
		q.Set("device_id", id)
	}
	endpoint := fmt.Sprintf("%s/v1/%s/developer-mdm-agent/latest-firewall?%s",
		strings.TrimRight(m.APIEndpoint, "/"), url.PathEscape(m.CustomerID), q.Encode())

	m.Logf("firewall: checking for the latest on-device firewall version...")
	var lastErr string
attempts:
	for attempt := 1; attempt <= apiAttempts; attempt++ {
		if attempt > 1 {
			if err := m.Sleep(ctx, time.Duration(attempt-1)*5*time.Second); err != nil {
				break
			}
		}
		body, status, err := m.get(ctx, endpoint)
		switch {
		case err != nil:
			lastErr = fmt.Sprintf("[%s] %v (attempt %d/%d)", telemetry.NetErrorCode(err), err, attempt, apiAttempts)
			continue
		case status == http.StatusBadRequest || status == http.StatusNotFound || status == http.StatusNotImplemented:
			m.Logf("firewall: the on-device firewall is not available yet (latest-firewall returned HTTP %d); skipping it on this tick", status)
			return nil, OutcomeNotAvailable
		case status >= 500:
			lastErr = fmt.Sprintf("[%s] HTTP %d (attempt %d/%d)", telemetry.HTTPStatusCode(status), status, attempt, apiAttempts)
			continue
		case status != http.StatusOK:
			// Any other 4xx won't change on retry.
			lastErr = fmt.Sprintf("[%s] HTTP %d (attempt %d/%d)", telemetry.HTTPStatusCode(status), status, attempt, apiAttempts)
			break attempts
		}
		var resp latestResponse
		if err := json.Unmarshal(body, &resp); err != nil {
			msg := fmt.Sprintf("Invalid latest-firewall response: %v", err)
			m.Logf("firewall: %s", msg)
			m.fail(ctx, CodeResponseInvalid, "", msg)
			return nil, OutcomeFailed
		}
		if resp.Action != actionInstall && resp.Action != actionUninstall {
			msg := fmt.Sprintf("Invalid latest-firewall response: action %q", resp.Action)
			m.Logf("firewall: %s", msg)
			m.fail(ctx, CodeResponseInvalid, "", msg)
			return nil, OutcomeFailed
		}
		return &resp, ""
	}
	msg := "Failed to fetch the latest on-device firewall info from the API: " + lastErr
	m.Logf("firewall: %s", msg)
	m.fail(ctx, CodeAPIFailed, "", msg)
	return nil, OutcomeFailed
}

func (m *Manager) get(ctx context.Context, endpoint string) ([]byte, int, error) {
	ctx, cancel := context.WithTimeout(ctx, apiTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+m.APIKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-Version", m.AgentVersion)
	req.Header.Set("User-Agent", "dmg/"+m.AgentVersion+" (firewall)")
	resp, err := m.HTTP.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, apiMaxBytes+1))
	if err != nil {
		return nil, 0, err
	}
	if len(body) > apiMaxBytes {
		return nil, 0, errors.New("latest-firewall response too large")
	}
	return body, resp.StatusCode, nil
}

// sendRemoved tells the API the requested removal is done (lifecycle
// "removed"), which marks the device removed in the console at once, like the
// loader's Send-OnDeviceFirewallRemoved.
func (m *Manager) sendRemoved(ctx context.Context) {
	if !m.sendLifecycle(ctx, "removed") {
		m.Logf("firewall: could not report the on-device firewall removal to the API; the console updates once its last check-in ages out")
	}
}

// sendLifecycle POSTs devices/<id>/firewall/lifecycle {"event":event}. Best
// effort, the loaders' rule: 2 attempts of 3 s; a 2xx or 4xx answer is final
// (reported true), anything else is not.
func (m *Manager) sendLifecycle(ctx context.Context, event string) bool {
	id := m.DeviceID()
	if id == "" {
		return false
	}
	endpoint := fmt.Sprintf("%s/v1/%s/developer-mdm-agent/devices/%s/firewall/lifecycle",
		strings.TrimRight(m.APIEndpoint, "/"), url.PathEscape(m.CustomerID), url.PathEscape(id))
	for attempt := 1; attempt <= lifecycleAttempts; attempt++ {
		if attempt > 1 {
			if m.Sleep(ctx, residueCheckPeriod) != nil {
				return false
			}
		}
		status, err := m.postLifecycle(ctx, endpoint, event)
		switch {
		case err == nil && status < 300:
			return true
		case err == nil && status < 500:
			m.Logf("firewall: the API did not record the on-device firewall event %q (HTTP %d)", event, status)
			return true
		}
	}
	return false
}

func (m *Manager) postLifecycle(ctx context.Context, endpoint, event string) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, lifecycleTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader([]byte(`{"event":"`+event+`"}`)))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+m.APIKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-Version", m.AgentVersion)
	resp, err := m.HTTP.Do(req)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}
