package deafguard

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHistory_Add_KeepsTheNewestEventsOfAFlow(t *testing.T) {
	h := newHistory(3, 10)
	for i := 0; i < 5; i++ {
		h.add(Event{FlowID: 1, Result: Result{Reason: string(rune('a' + i))}})
	}

	events := h.list(1)
	require.Len(t, events, 3)
	assert.Equal(t, []string{"c", "d", "e"}, []string{events[0].Reason, events[1].Reason, events[2].Reason})
	assert.Equal(t, []int64{3, 4, 5}, []int64{events[0].ID, events[1].ID, events[2].ID})
}

func TestHistory_Add_ForgetsTheFlowWrittenLeastRecently(t *testing.T) {
	h := newHistory(5, 2)
	h.add(Event{FlowID: 1})
	h.add(Event{FlowID: 2})
	h.add(Event{FlowID: 1})
	h.add(Event{FlowID: 3})

	assert.Len(t, h.list(1), 2)
	assert.Empty(t, h.list(2))
	assert.Len(t, h.list(3), 1)
}

func TestHistory_List_ReturnsACopy(t *testing.T) {
	h := newHistory(5, 2)
	h.add(Event{FlowID: 1, Result: Result{Reason: "kept"}})

	events := h.list(1)
	events[0].Reason = "changed"

	assert.Equal(t, "kept", h.list(1)[0].Reason)
}
