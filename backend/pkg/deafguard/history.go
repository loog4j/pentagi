package deafguard

import (
	"sync"
	"time"
)

// Events live only in memory: a restart empties the history, and the tool
// call log keeps the durable record of every blocked call.
const (
	historyPerFlow    = 500
	historyFlows      = 256
	eventCommandLimit = 200
)

type Event struct {
	ID     int64
	FlowID int64
	Time   time.Time
	Result
}

// history keeps the last perFlow events of the maxFlows flows written to most
// recently.
type history struct {
	mu       sync.Mutex
	seq      int64
	perFlow  int
	maxFlows int
	flows    map[int64][]Event
	touched  map[int64]int64
}

func newHistory(perFlow, maxFlows int) *history {
	return &history{
		perFlow:  perFlow,
		maxFlows: maxFlows,
		flows:    map[int64][]Event{},
		touched:  map[int64]int64{},
	}
}

func (h *history) add(ev Event) Event {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.seq++
	ev.ID = h.seq
	events := append(h.flows[ev.FlowID], ev)
	if len(events) > h.perFlow {
		events = append([]Event(nil), events[len(events)-h.perFlow:]...)
	}
	h.flows[ev.FlowID] = events
	h.touched[ev.FlowID] = h.seq
	if len(h.flows) > h.maxFlows {
		oldest, at := int64(0), int64(-1)
		for id, seq := range h.touched {
			if at < 0 || seq < at {
				oldest, at = id, seq
			}
		}
		delete(h.flows, oldest)
		delete(h.touched, oldest)
	}
	return ev
}

func (h *history) list(flowID int64) []Event {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]Event(nil), h.flows[flowID]...)
}
