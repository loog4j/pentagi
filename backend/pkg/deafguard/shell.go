package deafguard

import (
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"
)

// word is one shell word after quote removal. Text the shell would expand at
// run time is kept verbatim, and such a word is not literal.
type word struct {
	text    string
	literal bool
	quoted  bool
	// dynEnd is the offset in text just past the last expansion, glob or brace
	// pattern; 0 when the word is literal.
	dynEnd int
	// subs are the bodies of $(...), `...`, <(...) and >(...) in the word.
	subs []string
}

type heredoc struct {
	strip  bool
	quoted bool
	delim  string
	body   string
}

type redirect struct {
	op     string
	target word
	doc    *heredoc
}

type simpleCommand struct {
	words  []word
	redirs []redirect
}

type pipeline struct {
	cmds []simpleCommand
}

var errUnterminated = errors.New("unterminated quote or substitution")

type tokenKind int

const (
	tokWord tokenKind = iota
	tokOp
	tokRedir
)

type token struct {
	kind tokenKind
	w    word
	op   string
	doc  *heredoc
}

type lexer struct {
	src     []rune
	pos     int
	toks    []token
	pending []*heredoc
}

// parseShell splits src into pipelines of simple commands. It follows bash
// quoting, expansion and redirection syntax closely enough to find every
// command that would run; control structures are flattened into the commands
// they contain.
func parseShell(src string) ([]pipeline, error) {
	l := &lexer{src: []rune(src)}
	if err := l.run(); err != nil {
		return nil, err
	}
	return assemble(l.toks), nil
}

func (l *lexer) peek(off int) rune {
	if l.pos+off < len(l.src) {
		return l.src[l.pos+off]
	}
	return 0
}

func (l *lexer) run() error {
	atWordStart := true
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		switch {
		case c == ' ' || c == '\t' || c == '\r':
			l.pos++
			atWordStart = true
		case c == '\\' && l.peek(1) == '\n':
			l.pos += 2
		case c == '\n':
			l.pos++
			l.toks = append(l.toks, token{kind: tokOp, op: "\n"})
			l.readHeredocs()
			atWordStart = true
		case c == '#' && atWordStart:
			for l.pos < len(l.src) && l.src[l.pos] != '\n' {
				l.pos++
			}
		case c == ';':
			l.pos++
			for l.pos < len(l.src) && (l.src[l.pos] == ';' || l.src[l.pos] == '&') {
				l.pos++
			}
			l.toks = append(l.toks, token{kind: tokOp, op: ";"})
			atWordStart = true
		case c == '&' || c == '|' || c == '(' || c == ')':
			l.lexControl()
			atWordStart = true
		case (c == '<' || c == '>') && l.peek(1) == '(':
			w, err := l.readProcSub()
			if err != nil {
				return err
			}
			l.toks = append(l.toks, token{kind: tokWord, w: w})
			atWordStart = false
		case c == '<' || c == '>':
			if err := l.lexRedirect(); err != nil {
				return err
			}
			atWordStart = true
		default:
			if l.fdPrefix() {
				continue
			}
			w, err := l.readWord()
			if err != nil {
				return err
			}
			l.toks = append(l.toks, token{kind: tokWord, w: w})
			atWordStart = false
		}
	}
	return nil
}

func (l *lexer) lexControl() {
	c, n := l.src[l.pos], l.peek(1)
	switch {
	case c == '&' && n == '&':
		l.pos += 2
		l.toks = append(l.toks, token{kind: tokOp, op: "&&"})
	case c == '&' && n == '>':
		l.pos++
		op := "&>"
		l.pos++
		if l.peek(0) == '>' {
			op = "&>>"
			l.pos++
		}
		l.toks = append(l.toks, token{kind: tokRedir, op: op})
	case c == '|' && n == '|':
		l.pos += 2
		l.toks = append(l.toks, token{kind: tokOp, op: "||"})
	case c == '|' && n == '&':
		l.pos += 2
		l.toks = append(l.toks, token{kind: tokOp, op: "|"})
	default:
		l.pos++
		l.toks = append(l.toks, token{kind: tokOp, op: string(c)})
	}
}

// fdPrefix consumes a file-descriptor number written directly before a
// redirection operator ("2>", "10<&") and reports whether it did.
func (l *lexer) fdPrefix() bool {
	i := l.pos
	for i < len(l.src) && l.src[i] >= '0' && l.src[i] <= '9' {
		i++
	}
	if i == l.pos || i >= len(l.src) || (l.src[i] != '<' && l.src[i] != '>') {
		return false
	}
	if i+1 < len(l.src) && l.src[i+1] == '(' {
		return false
	}
	l.pos = i
	return true
}

func (l *lexer) lexRedirect() error {
	ops := []string{"<<<", "<<-", "<<", "<>", "<&", ">>", ">|", ">&", "<", ">"}
	rest := string(l.src[l.pos:min(l.pos+3, len(l.src))])
	for _, op := range ops {
		if !strings.HasPrefix(rest, op) {
			continue
		}
		l.pos += utf8.RuneCountInString(op)
		tok := token{kind: tokRedir, op: op}
		if op == "<<" || op == "<<-" {
			for l.pos < len(l.src) && (l.src[l.pos] == ' ' || l.src[l.pos] == '\t') {
				l.pos++
			}
			w, err := l.readWord()
			if err != nil {
				return err
			}
			doc := &heredoc{strip: op == "<<-", quoted: w.quoted, delim: w.text}
			l.pending = append(l.pending, doc)
			tok.w, tok.doc = w, doc
		}
		l.toks = append(l.toks, tok)
		return nil
	}
	return nil
}

func (l *lexer) readHeredocs() {
	for _, doc := range l.pending {
		var body strings.Builder
		for l.pos < len(l.src) {
			end := l.pos
			for end < len(l.src) && l.src[end] != '\n' {
				end++
			}
			line := string(l.src[l.pos:end])
			l.pos = min(end+1, len(l.src))
			if doc.strip {
				line = strings.TrimLeft(line, "\t")
			}
			if line == doc.delim {
				break
			}
			body.WriteString(line)
			body.WriteByte('\n')
		}
		doc.body = body.String()
	}
	l.pending = nil
}

func (l *lexer) readProcSub() (word, error) {
	open := l.src[l.pos]
	body, end, err := l.balanced(l.pos+2, '(', ')')
	if err != nil {
		return word{}, err
	}
	l.pos = end + 1
	text := string(open) + "(" + body + ")"
	return word{text: text, dynEnd: len(text), subs: []string{body}}, nil
}

func (l *lexer) readWord() (word, error) {
	var b strings.Builder
	w := word{literal: true}
	dynamic := func() {
		w.literal = false
		w.dynEnd = b.Len()
	}
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		switch c {
		case ' ', '\t', '\r', '\n', ';', '&', '|', '(', ')', '<', '>':
			w.text = b.String()
			return w, nil
		case '\\':
			w.quoted = true
			switch {
			case l.peek(1) == '\n':
				l.pos += 2
			case l.pos+1 < len(l.src):
				b.WriteRune(l.src[l.pos+1])
				l.pos += 2
			default:
				b.WriteRune(c)
				l.pos++
			}
		case '\'':
			w.quoted = true
			end := l.indexFrom(l.pos+1, '\'')
			if end < 0 {
				return word{}, errUnterminated
			}
			b.WriteString(string(l.src[l.pos+1 : end]))
			l.pos = end + 1
		case '"':
			w.quoted = true
			if err := l.readDouble(&b, &w, dynamic); err != nil {
				return word{}, err
			}
		case '`':
			body, err := l.readBacktick()
			if err != nil {
				return word{}, err
			}
			b.WriteString("`" + body + "`")
			w.subs = append(w.subs, body)
			dynamic()
		case '$':
			if err := l.readDollar(&b, &w, dynamic); err != nil {
				return word{}, err
			}
		case '*', '?':
			b.WriteRune(c)
			l.pos++
			dynamic()
		case '[':
			b.WriteRune(c)
			l.pos++
			if l.wordHas(']') {
				dynamic()
			}
		case '{':
			end := l.braceEnd()
			b.WriteRune(c)
			l.pos++
			if end > 0 {
				b.WriteString(string(l.src[l.pos : end+1]))
				l.pos = end + 1
				dynamic()
			}
		default:
			b.WriteRune(c)
			l.pos++
		}
	}
	w.text = b.String()
	return w, nil
}

func (l *lexer) indexFrom(start int, r rune) int {
	for i := start; i < len(l.src); i++ {
		if l.src[i] == r {
			return i
		}
	}
	return -1
}

// wordHas reports whether r occurs before the end of the current word.
func (l *lexer) wordHas(r rune) bool {
	for i := l.pos; i < len(l.src); i++ {
		switch l.src[i] {
		case r:
			return true
		case ' ', '\t', '\n', ';', '&', '|', '(', ')', '<', '>':
			return false
		}
	}
	return false
}

// braceEnd returns the index of the '}' closing a brace expansion that starts
// at l.pos ("{a,b}", "{1..3}"), or -1 when the brace is a plain character.
func (l *lexer) braceEnd() int {
	expands := false
	for i := l.pos + 1; i < len(l.src); i++ {
		switch l.src[i] {
		case '}':
			if expands {
				return i
			}
			return -1
		case ',':
			expands = true
		case '.':
			if i+1 < len(l.src) && l.src[i+1] == '.' {
				expands = true
			}
		case ' ', '\t', '\n', ';', '&', '|', '(', ')', '<', '>', '\'', '"', '{':
			return -1
		}
	}
	return -1
}

func (l *lexer) readDouble(b *strings.Builder, w *word, dynamic func()) error {
	l.pos++
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		switch c {
		case '"':
			l.pos++
			return nil
		case '\\':
			n := l.peek(1)
			switch n {
			case '$', '`', '"', '\\':
				b.WriteRune(n)
				l.pos += 2
			case '\n':
				l.pos += 2
			default:
				b.WriteRune(c)
				l.pos++
			}
		case '`':
			body, err := l.readBacktick()
			if err != nil {
				return err
			}
			b.WriteString("`" + body + "`")
			w.subs = append(w.subs, body)
			dynamic()
		case '$':
			if n := l.peek(1); n == '\'' || n == '"' {
				b.WriteRune(c)
				l.pos++
				continue
			}
			if err := l.readDollar(b, w, dynamic); err != nil {
				return err
			}
		default:
			b.WriteRune(c)
			l.pos++
		}
	}
	return errUnterminated
}

func (l *lexer) readBacktick() (string, error) {
	var b strings.Builder
	for i := l.pos + 1; i < len(l.src); i++ {
		switch l.src[i] {
		case '\\':
			if i+1 < len(l.src) {
				if n := l.src[i+1]; n == '`' || n == '\\' || n == '$' {
					b.WriteRune(n)
				} else {
					b.WriteRune('\\')
					b.WriteRune(n)
				}
				i++
			}
		case '`':
			l.pos = i + 1
			return b.String(), nil
		default:
			b.WriteRune(l.src[i])
		}
	}
	return "", errUnterminated
}

func (l *lexer) readDollar(b *strings.Builder, w *word, dynamic func()) error {
	n := l.peek(1)
	switch {
	case n == '\'':
		w.quoted = true
		text, end, err := l.ansiC(l.pos + 2)
		if err != nil {
			return err
		}
		b.WriteString(text)
		l.pos = end + 1
	case n == '"':
		w.quoted = true
		l.pos++
		return l.readDouble(b, w, dynamic)
	case n == '(' && l.peek(2) == '(':
		body, end, err := l.balanced(l.pos+2, '(', ')')
		if err != nil {
			return err
		}
		b.WriteString("$(" + body + ")")
		w.subs = append(w.subs, nestedSubs(body)...)
		l.pos = end + 1
		dynamic()
	case n == '(':
		body, end, err := l.balanced(l.pos+2, '(', ')')
		if err != nil {
			return err
		}
		b.WriteString("$(" + body + ")")
		w.subs = append(w.subs, body)
		l.pos = end + 1
		dynamic()
	case n == '{':
		body, end, err := l.balanced(l.pos+2, '{', '}')
		if err != nil {
			return err
		}
		b.WriteString("${" + body + "}")
		w.subs = append(w.subs, nestedSubs(body)...)
		l.pos = end + 1
		dynamic()
	case n == '_' || (n >= 'a' && n <= 'z') || (n >= 'A' && n <= 'Z'):
		i := l.pos + 1
		for i < len(l.src) && (l.src[i] == '_' || isAlnum(l.src[i])) {
			i++
		}
		b.WriteString(string(l.src[l.pos:i]))
		l.pos = i
		dynamic()
	case (n >= '0' && n <= '9') || strings.ContainsRune("@*#?$!-", n):
		b.WriteString(string(l.src[l.pos : l.pos+2]))
		l.pos += 2
		dynamic()
	default:
		b.WriteRune('$')
		l.pos++
	}
	return nil
}

func isAlnum(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
}

// balanced returns the text between start and the bracket that closes the one
// just before start, skipping quoted text and nested brackets.
func (l *lexer) balanced(start int, open, close rune) (string, int, error) {
	depth := 1
	for i := start; i < len(l.src); i++ {
		switch c := l.src[i]; c {
		case '\\':
			i++
		case '\'':
			end := l.indexFrom(i+1, '\'')
			if end < 0 {
				return "", 0, errUnterminated
			}
			i = end
		case '"':
			for i++; i < len(l.src) && l.src[i] != '"'; i++ {
				if l.src[i] == '\\' {
					i++
				}
			}
			if i >= len(l.src) {
				return "", 0, errUnterminated
			}
		case open:
			depth++
		case close:
			depth--
			if depth == 0 {
				return string(l.src[start:i]), i, nil
			}
		}
	}
	return "", 0, errUnterminated
}

// ansiC decodes a $'...' string starting at start and returns the decoded
// text and the index of the closing quote.
func (l *lexer) ansiC(start int) (string, int, error) {
	var b strings.Builder
	for i := start; i < len(l.src); i++ {
		c := l.src[i]
		if c == '\'' {
			return b.String(), i, nil
		}
		if c != '\\' || i+1 >= len(l.src) {
			b.WriteRune(c)
			continue
		}
		i++
		switch e := l.src[i]; e {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case 'a':
			b.WriteByte('\a')
		case 'b':
			b.WriteByte('\b')
		case 'e', 'E':
			b.WriteByte(0x1b)
		case 'f':
			b.WriteByte('\f')
		case 'v':
			b.WriteByte('\v')
		case 'x', 'u', 'U':
			limit := map[rune]int{'x': 2, 'u': 4, 'U': 8}[e]
			j := i + 1
			for j < len(l.src) && j-i-1 < limit && isHex(l.src[j]) {
				j++
			}
			if v, err := strconv.ParseUint(string(l.src[i+1:j]), 16, 32); err == nil && j > i+1 {
				if e == 'x' {
					b.WriteByte(byte(v))
				} else {
					b.WriteRune(rune(v))
				}
				i = j - 1
			} else {
				b.WriteRune('\\')
				b.WriteRune(e)
			}
		case '0', '1', '2', '3', '4', '5', '6', '7':
			j := i
			for j < len(l.src) && j-i < 3 && l.src[j] >= '0' && l.src[j] <= '7' {
				j++
			}
			v, _ := strconv.ParseUint(string(l.src[i:j]), 8, 16)
			b.WriteByte(byte(v))
			i = j - 1
		default:
			b.WriteRune(e)
		}
	}
	return "", 0, errUnterminated
}

func isHex(r rune) bool {
	return (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')
}

// nestedSubs finds the command substitutions inside a ${...} or $((...)) body.
func nestedSubs(body string) []string {
	l := &lexer{src: []rune(body)}
	var subs []string
	for l.pos < len(l.src) {
		switch {
		case l.src[l.pos] == '$' && l.peek(1) == '(' && l.peek(2) != '(':
			inner, end, err := l.balanced(l.pos+2, '(', ')')
			if err != nil {
				return append(subs, string(l.src[l.pos+2:]))
			}
			subs = append(subs, inner)
			l.pos = end + 1
		case l.src[l.pos] == '`':
			inner, err := l.readBacktick()
			if err != nil {
				return append(subs, string(l.src[l.pos+1:]))
			}
			subs = append(subs, inner)
		default:
			l.pos++
		}
	}
	return subs
}

func assemble(toks []token) []pipeline {
	var (
		out []pipeline
		cur pipeline
		cmd simpleCommand
	)
	flushCmd := func() {
		if len(cmd.words) > 0 || len(cmd.redirs) > 0 {
			cur.cmds = append(cur.cmds, cmd)
		}
		cmd = simpleCommand{}
	}
	flushPipe := func() {
		flushCmd()
		if len(cur.cmds) > 0 {
			out = append(out, cur)
		}
		cur = pipeline{}
	}
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		switch t.kind {
		case tokWord:
			cmd.words = append(cmd.words, t.w)
		case tokRedir:
			r := redirect{op: t.op, target: t.w, doc: t.doc}
			if t.doc == nil && i+1 < len(toks) && toks[i+1].kind == tokWord {
				r.target = toks[i+1].w
				i++
			}
			cmd.redirs = append(cmd.redirs, r)
		case tokOp:
			if t.op == "|" {
				flushCmd()
			} else {
				flushPipe()
			}
		}
	}
	flushPipe()
	return out
}
