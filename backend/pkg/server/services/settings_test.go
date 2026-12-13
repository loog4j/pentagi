package services

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"pentagi/pkg/config"
	"pentagi/pkg/deafguard"
	"pentagi/pkg/server/models"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func deafGuardRequest(t *testing.T, handler gin.HandlerFunc, method, body string) (*httptest.ResponseRecorder, models.DeafGuardConfig) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Set("uid", uint64(7))
	c.Request = httptest.NewRequest(method, "/deafguard/config", strings.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	handler(c)

	var resp struct {
		Data models.DeafGuardConfig `json:"data"`
	}
	if w.Code == http.StatusOK {
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	}
	return w, resp.Data
}

func TestSettings_GetDeafGuardConfig_ReturnsTheLivePolicy(t *testing.T) {
	guard, err := deafguard.New(true, "warn", true)
	require.NoError(t, err)
	svc := NewSettingsService(&config.Config{DeafGuard: guard})

	w, got := deafGuardRequest(t, svc.GetDeafGuardConfig, http.MethodGet, "")

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, models.DeafGuardConfig{Enabled: true, Mode: "warn", Locked: true}, got)
}

func TestSettings_PutDeafGuardConfig_ChangesTheLivePolicy(t *testing.T) {
	cases := []struct {
		name       string
		locked     bool
		body       string
		wantCode   int
		wantPolicy deafguard.Settings
	}{
		{"mode only", false, `{"mode":"enforce"}`, http.StatusOK, deafguard.Settings{Enabled: true, Mode: deafguard.ModeEnforce}},
		{"switch off", false, `{"enabled":false}`, http.StatusOK, deafguard.Settings{Enabled: false, Mode: deafguard.ModeLog}},
		{"both", false, `{"enabled":true,"mode":"warn"}`, http.StatusOK, deafguard.Settings{Enabled: true, Mode: deafguard.ModeWarn}},
		{"unknown mode", false, `{"mode":"strict"}`, http.StatusBadRequest, deafguard.Settings{Enabled: true, Mode: deafguard.ModeLog}},
		{"malformed body", false, `{"mode":`, http.StatusBadRequest, deafguard.Settings{Enabled: true, Mode: deafguard.ModeLog}},
		{"locked", true, `{"enabled":false}`, http.StatusForbidden, deafguard.Settings{Enabled: true, Mode: deafguard.ModeLog, Locked: true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			guard, err := deafguard.New(true, "log", tc.locked)
			require.NoError(t, err)
			svc := NewSettingsService(&config.Config{DeafGuard: guard})

			w, got := deafGuardRequest(t, svc.PutDeafGuardConfig, http.MethodPut, tc.body)

			assert.Equal(t, tc.wantCode, w.Code, w.Body.String())
			assert.Equal(t, tc.wantPolicy, guard.Settings())
			if tc.wantCode == http.StatusOK {
				assert.Equal(t, models.DeafGuardConfig{
					Enabled: tc.wantPolicy.Enabled, Mode: string(tc.wantPolicy.Mode), Locked: tc.wantPolicy.Locked,
				}, got)
			}
		})
	}
}

func TestSettings_PutDeafGuardConfig_ReportsAMissingGuard(t *testing.T) {
	svc := NewSettingsService(&config.Config{})

	w, _ := deafGuardRequest(t, svc.GetDeafGuardConfig, http.MethodGet, "")
	assert.Equal(t, http.StatusServiceUnavailable, w.Code)

	w, _ = deafGuardRequest(t, svc.PutDeafGuardConfig, http.MethodPut, `{"mode":"log"}`)
	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
}
