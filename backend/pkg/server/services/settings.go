package services

import (
	"errors"
	"net/http"
	"slices"

	"pentagi/pkg/config"
	"pentagi/pkg/deafguard"
	"pentagi/pkg/server/logger"
	"pentagi/pkg/server/models"
	"pentagi/pkg/server/response"
	"pentagi/pkg/version"

	"github.com/gin-gonic/gin"
	"github.com/sirupsen/logrus"
)

type SettingsService struct {
	cfg *config.Config
}

func NewSettingsService(cfg *config.Config) *SettingsService {
	return &SettingsService{cfg: cfg}
}

// GetSettings is a function to return settings
// @Summary Retrieve settings
// @Tags Settings
// @Produce json
// @Security BearerAuth
// @Success 200 {object} response.successResp{data=models.Settings} "settings received successful"
// @Failure 403 {object} response.errorResp "getting settings not permitted"
// @Router /settings/ [get]
func (s *SettingsService) GetSettings(c *gin.Context) {
	privs := c.GetStringSlice("prm")
	if !slices.Contains(privs, "settings.view") {
		logger.FromContext(c).Errorf("error filtering user role permissions: permission not found")
		response.Error(c, response.ErrNotPermitted, nil)
		return
	}

	settings := models.Settings{
		Debug:              s.cfg.Debug,
		AskUser:            s.cfg.AskUser,
		Version:            version.GetBinaryVersion(),
		DockerInside:       s.cfg.DockerInside,
		IsDevelopMode:      version.IsDevelopMode(),
		AssistantUseAgents: s.cfg.AssistantUseAgents,
	}

	response.Success(c, http.StatusOK, settings)
}

func deafGuardConfig(st deafguard.Settings) models.DeafGuardConfig {
	return models.DeafGuardConfig{Enabled: st.Enabled, Mode: string(st.Mode), Locked: st.Locked}
}

// GetDeafGuardConfig is a function to return the live Deaf Guard policy
// @Summary Retrieve Deaf Guard policy
// @Tags Settings
// @Produce json
// @Security BearerAuth
// @Success 200 {object} response.successResp{data=models.DeafGuardConfig} "deaf guard policy received successful"
// @Failure 403 {object} response.errorResp "getting deaf guard policy not permitted"
// @Failure 503 {object} response.errorResp "deaf guard is not configured"
// @Router /deafguard/config [get]
func (s *SettingsService) GetDeafGuardConfig(c *gin.Context) {
	if s.cfg.DeafGuard == nil {
		response.Error(c, response.ErrDeafGuardUnavailable, nil)
		return
	}

	response.Success(c, http.StatusOK, deafGuardConfig(s.cfg.DeafGuard.Settings()))
}

// PutDeafGuardConfig is a function to change the live Deaf Guard policy
// @Summary Change Deaf Guard policy
// @Description Applies to every flow at once, running flows included, until the server restarts and DEAF_GUARD_* apply again.
// @Tags Settings
// @Accept json
// @Produce json
// @Security BearerAuth
// @Param json body models.DeafGuardConfigUpdate true "policy fields to change"
// @Success 200 {object} response.successResp{data=models.DeafGuardConfig} "deaf guard policy updated successful"
// @Failure 400 {object} response.errorResp "invalid deaf guard request data"
// @Failure 403 {object} response.errorResp "changing deaf guard policy not permitted or locked"
// @Failure 503 {object} response.errorResp "deaf guard is not configured"
// @Router /deafguard/config [put]
func (s *SettingsService) PutDeafGuardConfig(c *gin.Context) {
	if s.cfg.DeafGuard == nil {
		response.Error(c, response.ErrDeafGuardUnavailable, nil)
		return
	}

	var update models.DeafGuardConfigUpdate
	if err := c.ShouldBindJSON(&update); err != nil {
		logger.FromContext(c).WithError(err).Errorf("error binding JSON")
		response.Error(c, response.ErrDeafGuardInvalidRequest, err)
		return
	}
	if err := update.Valid(); err != nil {
		logger.FromContext(c).WithError(err).Errorf("error validating JSON")
		response.Error(c, response.ErrDeafGuardInvalidRequest, err)
		return
	}

	prev, next, err := s.cfg.DeafGuard.Update(update.Enabled, update.Mode)
	switch {
	case errors.Is(err, deafguard.ErrLocked):
		logger.FromContext(c).WithField("uid", c.GetUint64("uid")).Warn("refused a change to the locked deaf guard policy")
		response.Error(c, response.ErrDeafGuardLocked, nil)
		return
	case err != nil:
		response.Error(c, response.ErrDeafGuardInvalidRequest, err)
		return
	}

	if prev != next {
		logger.FromContext(c).WithFields(logrus.Fields{
			"uid":          c.GetUint64("uid"),
			"enabled_was":  prev.Enabled,
			"enabled":      next.Enabled,
			"mode_was":     prev.Mode,
			"mode":         next.Mode,
			"audit_action": "deafguard.policy_changed",
		}).Warn("deaf guard policy changed")
	}

	response.Success(c, http.StatusOK, deafGuardConfig(next))
}
