package deafguard

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func words(p []pipeline) [][]string {
	var out [][]string
	for _, pl := range p {
		for _, c := range pl.cmds {
			var ws []string
			for _, w := range c.words {
				ws = append(ws, w.text)
			}
			out = append(out, ws)
		}
	}
	return out
}

func TestShell_ParseShell_RemovesQuotesTheWayBashDoes(t *testing.T) {
	cases := map[string][]string{
		`echo 'a b' "c d" e\ f`:  {"echo", "a b", "c d", "e f"},
		`n''s"en"ter`:            {"nsenter"},
		`$'\x6e\x73\145nter\t!'`: {"nsenter\t!"},
		`echo "a \"q\" \$x \\"`:  {"echo", `a "q" $x \`},
		"echo a\\\nb":            {"echo", "ab"},
		`echo $"loc"`:            {"echo", "loc"},
	}
	for src, want := range cases {
		p, err := parseShell(src)
		require.NoError(t, err, src)
		assert.Equal(t, [][]string{want}, words(p), src)
	}
}

func TestShell_ParseShell_MarksWhatExpandsAtRunTime(t *testing.T) {
	cases := map[string]bool{
		"plain":       true,
		"'$x'":        true,
		`"$x"`:        false,
		"${x}":        false,
		"$(id)":       false,
		"`id`":        false,
		"a*":          false,
		"[ab]":        false,
		"[":           true,
		"{a,b}":       false,
		"{a..c}":      false,
		"{json}":      true,
		"$((1+1))":    false,
		"<(id)":       false,
		"'{a,b}'":     true,
		`"$"`:         true,
		"user@host:x": true,
	}
	for src, literal := range cases {
		p, err := parseShell(src)
		require.NoError(t, err, src)
		require.Len(t, p, 1, src)
		assert.Equal(t, literal, p[0].cmds[0].words[0].literal, src)
	}
}

func TestShell_ParseShell_CollectsCommandSubstitutions(t *testing.T) {
	p, err := parseShell("echo $(id -u) `whoami` \"$(cat $(ls))\" ${x:-$(date)} <(ps)")
	require.NoError(t, err)

	var subs []string
	for _, w := range p[0].cmds[0].words {
		subs = append(subs, w.subs...)
	}
	assert.Equal(t, []string{"id -u", "whoami", "cat $(ls)", "date", "ps"}, subs)
}

func TestShell_ParseShell_SplitsPipelinesAndLists(t *testing.T) {
	p, err := parseShell("a | b |& c; d && e || f & g\nh # i ; j")
	require.NoError(t, err)
	require.Len(t, p, 6)
	assert.Len(t, p[0].cmds, 3)
	assert.Equal(t, [][]string{{"a"}, {"b"}, {"c"}, {"d"}, {"e"}, {"f"}, {"g"}, {"h"}}, words(p))
}

func TestShell_ParseShell_ReadsRedirectionsAndHeredocs(t *testing.T) {
	p, err := parseShell("cat <<'EOF' 2>/dev/null >> out.txt | bash\nline $x\nEOF\nnext <<- END\n\tbody\n\tEND\nfoo <<< 'here'")
	require.NoError(t, err)
	require.Len(t, p, 3)

	cat := p[0].cmds[0]
	require.Len(t, cat.redirs, 3)
	assert.Equal(t, "<<", cat.redirs[0].op)
	assert.True(t, cat.redirs[0].doc.quoted)
	assert.Equal(t, "line $x\n", cat.redirs[0].doc.body)
	assert.Equal(t, ">", cat.redirs[1].op)
	assert.Equal(t, "/dev/null", cat.redirs[1].target.text)
	assert.Equal(t, ">>", cat.redirs[2].op)
	assert.Equal(t, "out.txt", cat.redirs[2].target.text)
	assert.Equal(t, "bash", p[0].cmds[1].words[0].text)

	next := p[1].cmds[0]
	assert.False(t, next.redirs[0].doc.quoted)
	assert.Equal(t, "body\n", next.redirs[0].doc.body)

	here := p[2].cmds[0]
	assert.Equal(t, "<<<", here.redirs[0].op)
	assert.Equal(t, "here", here.redirs[0].target.text)
}

func TestShell_ParseShell_RejectsUnterminatedText(t *testing.T) {
	for _, src := range []string{`echo "a`, `echo 'a`, "echo `a", "echo $(a", "echo ${a", `echo $'a`} {
		_, err := parseShell(src)
		assert.ErrorIs(t, err, errUnterminated, src)
	}
}
