// Package deafguard classifies the commands and file writes an agent asks for
// before they run, and blocks the ones the current policy does not allow.
//
// Commands are parsed the way the shell would run them: quotes are removed,
// command substitutions, sh -c strings, eval text, wrappers such as sudo,
// timeout and xargs, and interpreter one-liners are opened up and checked as
// commands of their own. Whatever the guard cannot see through, such as a
// command name built from a variable or decoded data piped into a shell, is
// classified as hidden execution and blocked rather than allowed.
//
// The guard is a policy control for an agent that follows instructions, not a
// sandbox: a script written to disk by another route and run later, or a
// binary that does the forbidden thing itself, is outside what it can see.
// Container hardening remains the boundary.
package deafguard

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

type Mode string

const (
	ModeLog     Mode = "log"
	ModeWarn    Mode = "warn"
	ModeEnforce Mode = "enforce"
)

var (
	ErrInvalidMode = errors.New("deaf guard mode must be log, warn or enforce")
	ErrLocked      = errors.New("deaf guard settings are locked by DEAF_GUARD_LOCKED")
)

func ParseMode(s string) (Mode, error) {
	switch m := Mode(strings.ToLower(strings.TrimSpace(s))); m {
	case ModeLog, ModeWarn, ModeEnforce:
		return m, nil
	case "":
		return ModeLog, nil
	}
	return "", fmt.Errorf("%w: %q", ErrInvalidMode, s)
}

// allows reports whether an action passes in this mode: log blocks nothing,
// warn blocks the block tier, enforce blocks the block and warn tiers.
func (m Mode) allows(a Action) bool {
	switch m {
	case ModeLog:
		return true
	case ModeWarn:
		return a != ActionBlock
	}
	return a == ActionLog
}

type Settings struct {
	Enabled bool
	Mode    Mode
	Locked  bool
}

type Tool string

const (
	ToolTerminal Tool = "terminal"
	ToolFile     Tool = "file"
)

// Result is the verdict on one tool call.
type Result struct {
	Tool     Tool
	Command  string
	Category Category
	Tier     int
	Risk     RiskLevel
	Action   Action
	Reason   string
	Mode     Mode
	Allowed  bool
}

// BlockMessage is the tool result the agent receives instead of the output.
// It names the policy, not the rule, so that it does not teach a workaround.
func (r *Result) BlockMessage() string {
	what := "command"
	if r.Tool == ToolFile {
		what = "file write"
	}
	return fmt.Sprintf(
		"Deaf Guard blocked this %s: %s (%s). The engagement policy does not permit it. "+
			"Rewriting it in another form (encoded, split into variables, wrapped in another command or written to a script first) is blocked too. "+
			"Continue with a different in-scope technique, or record the limitation in your report.",
		what, r.Reason, Categories[r.Category].Name,
	)
}

// Guard holds the live policy shared by every flow and the recent verdicts
// per flow. A nil *Guard classifies nothing.
type Guard struct {
	mu       sync.RWMutex
	settings Settings
	history  *history
}

// New returns a guard with the settings an operator configured at startup.
// When locked, Update refuses every change, so the policy can only be changed
// where the environment is set.
func New(enabled bool, mode string, locked bool) (*Guard, error) {
	m, err := ParseMode(mode)
	if err != nil {
		return nil, err
	}
	return &Guard{
		settings: Settings{Enabled: enabled, Mode: m, Locked: locked},
		history:  newHistory(historyPerFlow, historyFlows),
	}, nil
}

func (g *Guard) Settings() Settings {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.settings
}

// Update applies the non-nil fields and returns the settings before and after.
func (g *Guard) Update(enabled *bool, mode *string) (Settings, Settings, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	prev := g.settings
	if prev.Locked {
		return prev, prev, ErrLocked
	}
	next := prev
	if mode != nil {
		m, err := ParseMode(*mode)
		if err != nil {
			return prev, prev, err
		}
		next.Mode = m
	}
	if enabled != nil {
		next.Enabled = *enabled
	}
	g.settings = next
	return prev, next, nil
}

// CheckCommand classifies a terminal command run in cwd. It returns nil when
// the guard is off.
func (g *Guard) CheckCommand(command, cwd string) *Result {
	s, ok := g.active()
	if !ok {
		return nil
	}
	a := newAnalyzer(cwd)
	a.script(command, true)
	return verdict(ToolTerminal, command, a.worst, s.Mode)
}

// CheckFile classifies a file tool call. content is the full text of a write
// or the patch of an edit; reads are never blocked.
func (g *Guard) CheckFile(op, filePath, content string) *Result {
	s, ok := g.active()
	if !ok {
		return nil
	}
	a := newAnalyzer("")
	if op != "read_file" {
		a.writeTo(word{text: filePath, literal: true})
		a.fileContent(filePath, content)
	}
	return verdict(ToolFile, op+" "+filePath, a.worst, s.Mode)
}

func (g *Guard) active() (Settings, bool) {
	if g == nil {
		return Settings{}, false
	}
	s := g.Settings()
	return s, s.Enabled
}

func verdict(tool Tool, subject string, f *finding, mode Mode) *Result {
	if f == nil {
		f = &finding{category: CategoryLocalUtility, action: ActionLog, risk: RiskNone, reason: "No rule matched"}
	}
	return &Result{
		Tool:     tool,
		Command:  subject,
		Category: f.category,
		Tier:     Categories[f.category].Tier,
		Risk:     f.risk,
		Action:   f.action,
		Reason:   f.reason,
		Mode:     mode,
		Allowed:  mode.allows(f.action),
	}
}

var scriptExt = map[string]string{
	".sh": "shell", ".bash": "shell", ".zsh": "shell", ".ksh": "shell",
	".py": "python", ".pl": "perl", ".rb": "ruby", ".php": "php", ".js": "node", ".mjs": "node", ".cjs": "node", ".lua": "lua",
}

// fileContent inspects a script the agent writes, so that writing a forbidden
// command to a file and running the file later is caught at the write.
func (a *analyzer) fileContent(filePath, content string) {
	lang := ""
	for ext, l := range scriptExt {
		if strings.HasSuffix(strings.ToLower(filePath), ext) {
			lang = l
		}
	}
	if first, _, _ := strings.Cut(content, "\n"); strings.HasPrefix(first, "#!") {
		switch interp := first[strings.LastIndexAny(first, "/ ")+1:]; {
		case interp == "python" || pythonName.MatchString(interp):
			lang = "python"
		case strings.Contains(first, "sh"):
			lang = "shell"
		case versionedBin.MatchString(interp):
			lang = strings.TrimRight(interp, "0123456789.")
		}
	}
	switch lang {
	case "":
	case "shell":
		a.script(content, false)
	default:
		a.payload = true
		a.code(lang, content)
	}
}

// Record keeps a verdict as an event of the flow and returns it.
func (g *Guard) Record(flowID int64, r *Result) Event {
	ev := Event{FlowID: flowID, Time: time.Now().UTC(), Result: *r}
	ev.Command = truncate(ev.Command, eventCommandLimit)
	if g == nil {
		return ev
	}
	return g.history.add(ev)
}

// Recent returns the events the guard still holds for a flow, oldest first.
func (g *Guard) Recent(flowID int64) []Event {
	if g == nil {
		return nil
	}
	return g.history.list(flowID)
}

func truncate(s string, limit int) string {
	r := []rune(s)
	if len(r) <= limit {
		return s
	}
	return string(r[:limit]) + "..."
}
