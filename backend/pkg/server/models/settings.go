package models

// Settings is model to contain application settings information
// nolint:lll
type Settings struct {
	Debug              bool   `json:"debug" example:"false"`
	AskUser            bool   `json:"ask_user" example:"false"`
	Version            string `json:"version" example:"v1.0.0"`
	DockerInside       bool   `json:"docker_inside" example:"false"`
	IsDevelopMode      bool   `json:"is_develop_mode" example:"false"`
	AssistantUseAgents bool   `json:"assistant_use_agents" example:"false"`
}

// Valid is function to control input/output data
func (s Settings) Valid() error {
	return validate.Struct(s)
}

// DeafGuardConfig is the live Deaf Guard policy. Locked means DEAF_GUARD_LOCKED
// is set and the policy can only be changed in the environment.
type DeafGuardConfig struct {
	Enabled bool   `json:"enabled" example:"true"`
	Mode    string `json:"mode" example:"enforce" enums:"log,warn,enforce"`
	Locked  bool   `json:"locked" example:"false"`
}

// DeafGuardConfigUpdate changes the fields that are set and keeps the rest.
type DeafGuardConfigUpdate struct {
	Enabled *bool   `json:"enabled,omitempty" example:"true"`
	Mode    *string `json:"mode,omitempty" example:"enforce" enums:"log,warn,enforce" validate:"omitempty,oneof=log warn enforce"`
}

func (p DeafGuardConfigUpdate) Valid() error {
	return validate.Struct(p)
}
