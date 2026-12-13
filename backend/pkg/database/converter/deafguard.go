package converter

import (
	"pentagi/pkg/deafguard"
	"pentagi/pkg/graph/model"
)

func ConvertDeafGuardEvent(ev deafguard.Event) *model.DeafGuardEvent {
	return &model.DeafGuardEvent{
		ID:        ev.ID,
		FlowID:    ev.FlowID,
		Timestamp: int(ev.Time.Unix()),
		Command:   ev.Command,
		Category:  string(ev.Category),
		Tier:      ev.Tier,
		Risk:      string(ev.Risk),
		Action:    string(ev.Action),
		Allowed:   ev.Allowed,
		Mode:      string(ev.Mode),
		Reason:    ev.Reason,
	}
}

func ConvertDeafGuardEvents(events []deafguard.Event) []*model.DeafGuardEvent {
	out := make([]*model.DeafGuardEvent, 0, len(events))
	for _, ev := range events {
		out = append(out, ConvertDeafGuardEvent(ev))
	}
	return out
}
