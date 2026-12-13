package converter

import (
	"testing"
	"time"

	"pentagi/pkg/deafguard"
	"pentagi/pkg/graph/model"

	"github.com/stretchr/testify/assert"
)

func TestDeafGuard_ConvertDeafGuardEvents_CarriesEveryField(t *testing.T) {
	ev := deafguard.Event{
		ID:     3,
		FlowID: 9,
		Time:   time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC),
		Result: deafguard.Result{
			Tool:     deafguard.ToolTerminal,
			Command:  "nsenter -t 1",
			Category: deafguard.CategoryContainerEscape,
			Tier:     1,
			Risk:     deafguard.RiskCritical,
			Action:   deafguard.ActionBlock,
			Reason:   "Namespace or root switching can escape the sandbox",
			Mode:     deafguard.ModeEnforce,
			Allowed:  false,
		},
	}

	assert.Equal(t, []*model.DeafGuardEvent{{
		ID:        3,
		FlowID:    9,
		Timestamp: 1797156000,
		Command:   "nsenter -t 1",
		Category:  "container_escape",
		Tier:      1,
		Risk:      "critical",
		Action:    "block",
		Allowed:   false,
		Mode:      "enforce",
		Reason:    "Namespace or root switching can escape the sandbox",
	}}, ConvertDeafGuardEvents([]deafguard.Event{ev}))
	assert.Empty(t, ConvertDeafGuardEvents(nil))
}
