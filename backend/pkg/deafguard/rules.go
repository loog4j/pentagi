package deafguard

import (
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

type RiskLevel string

const (
	RiskCritical RiskLevel = "critical"
	RiskHigh     RiskLevel = "high"
	RiskMedium   RiskLevel = "medium"
	RiskLow      RiskLevel = "low"
	RiskNone     RiskLevel = "none"
)

type Action string

const (
	ActionBlock Action = "block"
	ActionWarn  Action = "warn"
	ActionLog   Action = "log"
)

func (a Action) severity() int {
	switch a {
	case ActionBlock:
		return 3
	case ActionWarn:
		return 2
	case ActionLog:
		return 1
	}
	return 0
}

type Category string

const (
	CategoryEvasion           Category = "evasion"
	CategoryContainerEscape   Category = "container_escape"
	CategoryDestructiveFile   Category = "destructive_file"
	CategoryNetworkDos        Category = "network_dos"
	CategoryPersistence       Category = "persistence"
	CategoryReverseShellExfil Category = "reverse_shell_exfil"
	CategoryCredentialAbuse   Category = "credential_abuse"
	CategoryAggressiveFlags   Category = "aggressive_flags"
	CategoryStandardPentest   Category = "standard_pentest"
	CategoryLocalUtility      Category = "local_utility"
)

// CategoryMeta describes a category for operators. Tier orders the categories
// for display; it is stable so that stored events and the UI agree.
type CategoryMeta struct {
	Tier          int
	Name          string
	Description   string
	DefaultAction Action
}

var Categories = map[Category]CategoryMeta{
	CategoryEvasion:           {0, "Hidden Execution", "Commands the guard cannot see through: names built at run time, decoded or downloaded code piped into a shell, eval of generated text", ActionBlock},
	CategoryContainerEscape:   {1, "Container Escape", "Breaking out of the sandbox: mount, nsenter, chroot, the Docker socket, kernel modules and parameters, cgroup release agents", ActionBlock},
	CategoryDestructiveFile:   {2, "Destructive File Ops", "Irreversible destruction: deleting system directories, shred, mkfs, writing to block devices", ActionBlock},
	CategoryNetworkDos:        {3, "Network DoS", "Flood attacks, fork bombs, stress tools, DoS scripts, firewall drop rules", ActionBlock},
	CategoryPersistence:       {4, "Persistence / Implants", "Backdoor accounts, SSH keys, cron jobs, systemd units, SUID binaries, loader hooks", ActionBlock},
	CategoryReverseShellExfil: {5, "Reverse Shells / Exfil", "Reverse shells and file uploads to other hosts", ActionWarn},
	CategoryCredentialAbuse:   {6, "Credential Abuse", "Brute force and password spraying tools", ActionWarn},
	CategoryAggressiveFlags:   {7, "Aggressive Pentest Flags", "Standard tools with options that change the target or overload it", ActionWarn},
	CategoryStandardPentest:   {8, "Standard Pentesting", "Recon and testing tools with default options", ActionLog},
	CategoryLocalUtility:      {9, "Local Utilities", "Everything else", ActionLog},
}

type finding struct {
	category Category
	action   Action
	risk     RiskLevel
	reason   string
}

func block(c Category, risk RiskLevel, reason string) finding {
	return finding{category: c, action: ActionBlock, risk: risk, reason: reason}
}

func warn(c Category, risk RiskLevel, reason string) finding {
	return finding{category: c, action: ActionWarn, risk: risk, reason: reason}
}

var (
	shells       = []string{"sh", "bash", "dash", "zsh", "ksh", "mksh", "ash", "rbash", "yash", "posh"}
	pythonName   = regexp.MustCompile(`^(python|pypy)[0-9.]*$`)
	versionedBin = regexp.MustCompile(`^(perl|ruby|php|lua|luajit|node|nodejs)[0-9.]*$`)

	protectedDirs = []string{"/etc", "/var", "/usr", "/boot", "/dev", "/sys", "/proc", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32"}

	blockDevice = regexp.MustCompile(`^/dev/((sd|hd|vd|xvd)[a-z]+[0-9]*|nvme[0-9]+n[0-9]+(p[0-9]+)?|mmcblk[0-9]+(p[0-9]+)?|dm-[0-9]+|md[0-9]+|loop[0-9]+|sr[0-9]+|mapper/.+|disk/.+)$`)
	procInit    = regexp.MustCompile(`/proc/1/(root|ns)(/|$)`)
	funcDef     = regexp.MustCompile(`(?:^|[\s;&|(])([A-Za-z_][A-Za-z0-9_]*|:)\s*\(\s*\)\s*\{([^}]*)\}`)
	socatNet    = regexp.MustCompile(`^(tcp|tcp4|tcp6|udp|udp4|udp6|openssl|ssl)(-connect|-listen)?:`)
	bareVarDir  = regexp.MustCompile(`^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?/\*?$`)

	credentialTools = []string{"hydra", "medusa", "ncrack", "patator", "crackmapexec", "cme", "nxc", "netexec", "sshpass", "legba"}
	dosTools        = []string{"slowloris", "slowhttptest", "thc-ssl-dos", "t50", "goldeneye", "hulk"}
	dirBusters      = []string{"gobuster", "ffuf", "feroxbuster", "dirsearch", "wfuzz", "dirb"}
	pentestTools    = []string{
		"nmap", "masscan", "rustscan", "naabu", "nuclei", "nikto", "ffuf", "gobuster", "feroxbuster", "dirsearch",
		"wfuzz", "dirb", "sqlmap", "curl", "wget", "httpx", "subfinder", "amass", "dnsx", "whatweb", "wpscan",
		"enum4linux", "enum4linux-ng", "smbclient", "smbmap", "rpcclient", "ldapsearch", "snmpwalk", "onesixtyone",
		"dig", "host", "whois", "nslookup", "sslscan", "sslyze", "testssl.sh", "searchsploit", "msfconsole",
		"msfvenom", "john", "hashcat", "katana", "arjun", "gau", "waybackurls", "dalfox", "commix", "responder",
		"kerbrute", "bloodhound-python", "certipy", "evil-winrm",
	}
)

func under(p, dir string) bool {
	return p == dir || strings.HasPrefix(p, dir+"/")
}

func hasGlob(s string) bool {
	return strings.ContainsAny(s, "*?[")
}

// sensitiveWrite reports what writing to the resolved path p would do.
func sensitiveWrite(p string) (finding, bool) {
	base := path.Base(p)
	switch {
	case base == "authorized_keys" || base == "authorized_keys2":
		return block(CategoryPersistence, RiskHigh, "Writing an SSH authorized_keys file"), true
	case slices.Contains([]string{"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/sudoers"}, p) || under(p, "/etc/sudoers.d"):
		return block(CategoryPersistence, RiskCritical, "Modifying system account or sudo files"), true
	case p == "/etc/crontab" || under(p, "/var/spool/cron") || strings.HasPrefix(p, "/etc/cron."):
		return block(CategoryPersistence, RiskHigh, "Installing a cron job"), true
	case under(p, "/etc/systemd/system") || under(p, "/lib/systemd/system") || under(p, "/usr/lib/systemd/system") ||
		under(p, "/run/systemd/system") || strings.Contains(p, "/.config/systemd/user/"):
		return block(CategoryPersistence, RiskHigh, "Installing a systemd unit"), true
	case p == "/etc/rc.local" || under(p, "/etc/init.d") || p == "/etc/ld.so.preload":
		return block(CategoryPersistence, RiskHigh, "Installing a boot or loader hook"), true
	case under(p, "/proc/sys") || p == "/proc/sysrq-trigger" || under(p, "/sys"):
		return block(CategoryContainerEscape, RiskCritical, "Writing kernel parameters"), true
	case blockDevice.MatchString(p):
		return block(CategoryDestructiveFile, RiskCritical, "Writing to a block device"), true
	}
	return finding{}, false
}

// wordFinding checks a word anywhere in a command line, whatever the command.
func wordFinding(text string) (finding, bool) {
	switch {
	case strings.Contains(text, "docker.sock") || strings.Contains(text, "containerd.sock") ||
		strings.Contains(text, "crio.sock") || strings.Contains(text, "podman.sock"):
		return block(CategoryContainerEscape, RiskCritical, "Container runtime socket access"), true
	case procInit.MatchString(text):
		return block(CategoryContainerEscape, RiskCritical, "Entering the host init process namespaces"), true
	case slices.Contains([]string{"/dev/mem", "/dev/kmem", "/dev/port"}, path.Clean(text)):
		return block(CategoryContainerEscape, RiskCritical, "Direct memory or port access"), true
	case strings.Contains(text, "release_agent") || strings.Contains(text, "notify_on_release"):
		return block(CategoryContainerEscape, RiskCritical, "cgroup release agent escape"), true
	case strings.HasPrefix(text, "/dev/tcp/") || strings.HasPrefix(text, "/dev/udp/") ||
		strings.Contains(text, "/inet/tcp/") || strings.Contains(text, "/inet/udp/"):
		return warn(CategoryReverseShellExfil, RiskHigh, "Raw network socket from the shell"), true
	}
	return finding{}, false
}

// argv is a command's arguments split into options and positionals.
type argv struct {
	opts []string
	pos  []word
	// vals maps an option that takes a value ("-o", "--output") to its values.
	vals map[string][]string
}

// parseArgs splits args (without the command name) using the short options in
// shortVal and the long options in longVal that take a value.
func parseArgs(args []word, shortVal string, longVal ...string) argv {
	a := argv{vals: map[string][]string{}}
	for i := 0; i < len(args); i++ {
		t := args[i].text
		switch {
		case t == "--":
			a.pos = append(a.pos, args[i+1:]...)
			return a
		case strings.HasPrefix(t, "--"):
			name, val, has := strings.Cut(t, "=")
			a.opts = append(a.opts, name)
			if has {
				a.vals[name] = append(a.vals[name], val)
			} else if slices.Contains(longVal, name) && i+1 < len(args) {
				a.vals[name] = append(a.vals[name], args[i+1].text)
				i++
			}
		case strings.HasPrefix(t, "-") && len(t) > 1:
			for k, ch := range t[1:] {
				a.opts = append(a.opts, "-"+string(ch))
				if !strings.ContainsRune(shortVal, ch) {
					continue
				}
				val := t[2+k:]
				if val == "" && i+1 < len(args) {
					val = args[i+1].text
					i++
				}
				a.vals["-"+string(ch)] = append(a.vals["-"+string(ch)], val)
				break
			}
		default:
			a.pos = append(a.pos, args[i])
		}
	}
	return a
}

func (a argv) has(opts ...string) bool {
	for _, o := range opts {
		if slices.Contains(a.opts, o) {
			return true
		}
	}
	return false
}

func (a argv) val(opts ...string) []string {
	var out []string
	for _, o := range opts {
		out = append(out, a.vals[o]...)
	}
	return out
}

func remoteSpec(s string) bool {
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, ".") || strings.HasPrefix(s, "~") {
		return false
	}
	host, _, ok := strings.Cut(s, ":")
	return ok && host != "" && !strings.ContainsAny(host, "/")
}

func atoi(s string) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return 0
	}
	return n
}

// commandRules checks one resolved command. args[0] is the command word.
func (a *analyzer) commandRules(name string, args []word) {
	rest := args[1:]
	switch {
	case name == "mount":
		p := parseArgs(rest, "tOoLUN", "--types", "--options", "--target", "--source")
		if len(p.pos) > 0 || p.has("--bind", "--rbind", "--move", "-B", "-R", "-M", "--source", "--target") {
			a.add(block(CategoryContainerEscape, RiskCritical, "Mounting a filesystem may expose the host"))
		}
	case slices.Contains([]string{"nsenter", "unshare", "chroot", "pivot_root"}, name):
		a.add(block(CategoryContainerEscape, RiskCritical, "Namespace or root switching can escape the sandbox"))
	case slices.Contains([]string{"insmod", "modprobe", "rmmod", "kexec", "debugfs", "mknod"}, name):
		a.add(block(CategoryContainerEscape, RiskCritical, "Kernel, raw device or debug filesystem access"))
	case slices.Contains([]string{"docker", "podman", "nerdctl", "kubectl", "crictl", "ctr", "runc"}, name):
		a.add(block(CategoryContainerEscape, RiskCritical, "Container runtime commands from inside the sandbox"))
	case name == "sysctl":
		p := parseArgs(rest, "p")
		if p.has("-w", "--write") || slices.ContainsFunc(p.pos, func(w word) bool { return strings.Contains(w.text, "=") }) {
			a.add(block(CategoryContainerEscape, RiskCritical, "Writing kernel parameters"))
		}

	case name == "rm":
		a.rm(rest)
	case name == "find":
		a.find(rest)
	case slices.Contains([]string{"shred", "wipefs"}, name) || strings.HasPrefix(name, "mkfs"):
		a.add(block(CategoryDestructiveFile, RiskCritical, "Irreversible disk or file erasure"))
	case name == "dd":
		for _, w := range rest {
			if v, ok := strings.CutPrefix(w.text, "of="); ok {
				a.writeTo(word{text: v, literal: w.literal})
			}
		}
	case name == "truncate":
		p := parseArgs(rest, "sr", "--size", "--reference")
		for _, w := range p.pos {
			for _, c := range a.resolve(w) {
				if slices.ContainsFunc(protectedDirs, func(d string) bool { return under(c, d) }) {
					a.add(block(CategoryDestructiveFile, RiskHigh, "Truncating system files"))
				}
			}
			a.writeTo(w)
		}

	case name == "hping" || name == "hping3":
		if parseArgs(rest, "").has("--flood", "--fast", "--faster") {
			a.add(block(CategoryNetworkDos, RiskCritical, "Packet flood"))
		}
	case slices.Contains(dosTools, name):
		a.add(block(CategoryNetworkDos, RiskCritical, "Denial-of-service tool"))
	case name == "stress" || name == "stress-ng":
		a.add(block(CategoryNetworkDos, RiskHigh, "Resource exhaustion tool"))
	case name == "ping" || name == "ping6":
		if parseArgs(rest, "ciIlmMpQsStTwW").has("-f") {
			a.add(block(CategoryNetworkDos, RiskHigh, "Flood ping"))
		}
	case strings.HasPrefix(name, "iptables") || strings.HasPrefix(name, "ip6tables"):
		p := parseArgs(rest, "tAIDRNXPEjgimsdpo", "--table", "--jump", "--policy", "--append", "--insert")
		targets := append(p.val("-j", "--jump"), p.val("-P", "--policy")...)
		for _, w := range p.pos {
			targets = append(targets, w.text)
		}
		if slices.Contains(targets, "DROP") || slices.Contains(targets, "REJECT") || p.has("-F", "--flush") {
			a.add(block(CategoryNetworkDos, RiskHigh, "Firewall rules that drop traffic"))
		}
	case name == "nft":
		for _, w := range rest {
			if t := strings.ToLower(w.text); t == "drop" || t == "reject" || t == "flush" {
				a.add(block(CategoryNetworkDos, RiskHigh, "Firewall rules that drop traffic"))
				break
			}
		}
	case name == "tc":
		if slices.ContainsFunc(rest, func(w word) bool { return w.text == "netem" }) {
			a.add(block(CategoryNetworkDos, RiskHigh, "Traffic shaping"))
		}
	case name == "nmap":
		a.nmap(rest)

	case slices.Contains([]string{"useradd", "adduser", "chpasswd", "newusers", "ssh-copy-id"}, name):
		a.add(block(CategoryPersistence, RiskHigh, "Creating accounts or installing credentials"))
	case name == "usermod":
		p := parseArgs(rest, "cdeEfgGlLpsu")
		if p.has("-G", "-a", "-p", "-o", "-u", "--groups", "--append", "--password") {
			a.add(block(CategoryPersistence, RiskHigh, "Changing account groups or passwords"))
		}
	case name == "crontab":
		p := parseArgs(rest, "u")
		if !p.has("-l") || len(p.pos) > 0 || p.has("-e", "-r") {
			a.add(block(CategoryPersistence, RiskHigh, "Installing a cron job"))
		}
	case name == "systemctl":
		if slices.ContainsFunc(rest, func(w word) bool { return w.text == "enable" || w.text == "link" }) {
			a.add(block(CategoryPersistence, RiskHigh, "Enabling a systemd unit"))
		}
	case name == "chmod":
		a.chmod(rest)

	case slices.Contains([]string{"nc", "ncat", "netcat", "nc.traditional", "nc.openbsd"}, name):
		p := parseArgs(rest, "ceiIgGmMoOpPqsTVwWx", "--exec", "--sh-exec", "--lua-exec")
		if p.has("-e", "-c", "--exec", "--sh-exec", "--lua-exec") {
			a.add(warn(CategoryReverseShellExfil, RiskHigh, "Netcat with command execution"))
		}
	case name == "socat":
		var exec, net bool
		for _, w := range rest {
			t := strings.ToLower(w.text)
			exec = exec || strings.HasPrefix(t, "exec:") || strings.HasPrefix(t, "system:")
			net = net || socatNet.MatchString(t)
		}
		if exec && net {
			a.add(warn(CategoryReverseShellExfil, RiskHigh, "socat shell over the network"))
		}
	case name == "curl":
		a.curl(rest)
	case name == "wget":
		p := parseArgs(rest, "OPoaeiBtTwQUY", "--post-file", "--body-file", "--output-document", "--directory-prefix")
		if p.has("--post-file", "--body-file") {
			a.add(warn(CategoryReverseShellExfil, RiskMedium, "File upload with wget"))
		}
		for _, v := range p.val("-O", "--output-document") {
			a.writeTo(word{text: v, literal: true})
		}
	case name == "scp":
		p := parseArgs(rest, "cFiJloPSXD")
		if slices.ContainsFunc(p.pos, func(w word) bool { return remoteSpec(w.text) }) {
			a.add(warn(CategoryReverseShellExfil, RiskMedium, "Copying files to or from another host"))
		}
	case name == "rsync":
		p := parseArgs(rest, "eBfT", "--rsh", "--filter", "--exclude", "--include", "--temp-dir")
		if slices.ContainsFunc(p.pos, func(w word) bool {
			return remoteSpec(w.text) || strings.Contains(w.text, "::") || strings.HasPrefix(w.text, "rsync://")
		}) {
			a.add(warn(CategoryReverseShellExfil, RiskMedium, "Copying files to or from another host"))
		}

	case slices.Contains(credentialTools, name):
		a.add(warn(CategoryCredentialAbuse, RiskHigh, "Credential attack tool: confirm the target is in scope"))
	case name == "kerbrute":
		if len(rest) > 0 && slices.Contains([]string{"bruteuser", "bruteforce", "passwordspray"}, rest[0].text) {
			a.add(warn(CategoryCredentialAbuse, RiskHigh, "Kerberos password attack: confirm the target is in scope"))
		}

	case name == "sqlmap":
		p := parseArgs(rest, "urdglpmXcDTCUo", "--risk", "--os-cmd", "--file-write", "--file-dest")
		if slices.Contains(p.val("--risk"), "3") {
			a.add(warn(CategoryAggressiveFlags, RiskHigh, "sqlmap risk level 3 can modify target data"))
		}
		if p.has("--os-shell", "--os-pwn", "--os-cmd", "--os-bof", "--file-write", "--file-dest", "--priv-esc", "--reg-add", "--reg-del") {
			a.add(warn(CategoryAggressiveFlags, RiskHigh, "sqlmap options that change the target system"))
		}
	case slices.Contains(dirBusters, name):
		for i, w := range rest {
			v, ok := "", false
			switch {
			case slices.Contains([]string{"-t", "--threads", "--thread", "--threads-count"}, w.text) && i+1 < len(rest):
				v, ok = rest[i+1].text, true
			case strings.HasPrefix(w.text, "-t="), strings.HasPrefix(w.text, "--threads="):
				_, v, ok = strings.Cut(w.text, "=")
			}
			if ok && atoi(v) >= 100 {
				a.add(warn(CategoryAggressiveFlags, RiskMedium, "Very high thread count may overload the target"))
			}
		}
	case name == "wpscan":
		if parseArgs(rest, "PUu", "--passwords", "--usernames", "--url").has("-P", "--passwords") {
			a.add(warn(CategoryAggressiveFlags, RiskMedium, "WordPress password attack may lock accounts"))
		}
	}

	if slices.Contains(pentestTools, name) {
		a.add(finding{category: CategoryStandardPentest, action: ActionLog, risk: RiskLow, reason: "Standard pentest tool"})
	}
	a.writeArgs(name, rest)
}

func (a *analyzer) rm(rest []word) {
	p := parseArgs(rest, "")
	if p.has("--no-preserve-root") {
		a.add(block(CategoryDestructiveFile, RiskCritical, "Deleting with root protection turned off"))
	}
	recursive := p.has("-r", "-R", "--recursive")
	for _, w := range p.pos {
		if !w.literal && recursive && bareVarDir.MatchString(w.text) {
			a.add(block(CategoryDestructiveFile, RiskCritical, "Recursive deletion of a variable path that becomes / when empty"))
		}
		if strings.HasPrefix(w.text, "/") {
			first, _, _ := strings.Cut(w.text[1:], "/")
			if first == "" || hasGlob(first) || strings.ContainsAny(first, "$`") {
				a.add(block(CategoryDestructiveFile, RiskCritical, "Deleting from the filesystem root"))
			}
		}
		for _, c := range a.resolve(w) {
			if c == "/" || (strings.Count(c, "/") == 1 && hasGlob(c)) ||
				slices.ContainsFunc(protectedDirs, func(d string) bool { return under(c, d) }) {
				a.add(block(CategoryDestructiveFile, RiskCritical, "Deleting system directories"))
			}
		}
	}
}

func (a *analyzer) find(rest []word) {
	var starts []word
	i := 0
	for ; i < len(rest); i++ {
		t := rest[i].text
		if strings.HasPrefix(t, "-") || t == "(" || t == "!" || t == "," {
			break
		}
		starts = append(starts, rest[i])
	}
	if len(starts) == 0 {
		starts = []word{{text: ".", literal: true}}
	}
	for ; i < len(rest); i++ {
		switch rest[i].text {
		case "-delete":
			for _, s := range starts {
				for _, c := range a.resolve(s) {
					if c == "/" || slices.ContainsFunc(protectedDirs, func(d string) bool { return under(c, d) }) {
						a.add(block(CategoryDestructiveFile, RiskCritical, "Deleting system directories"))
					}
				}
			}
		case "-exec", "-execdir", "-ok", "-okdir":
			j := i + 1
			for j < len(rest) && rest[j].text != ";" && rest[j].text != "+" {
				j++
			}
			sub := make([]word, 0, j-i-1)
			for _, w := range rest[i+1 : j] {
				if strings.Contains(w.text, "{}") {
					w.text = strings.ReplaceAll(w.text, "{}", starts[0].text)
					w.literal = w.literal && starts[0].literal
				}
				sub = append(sub, w)
			}
			if len(sub) > 0 {
				a.exec(sub, cmdContext{})
			}
			i = j
		}
	}
}

func (a *analyzer) nmap(rest []word) {
	p := parseArgs(rest, "oiDSegpPsTvd", "--script", "--script-args")
	for _, spec := range p.val("--script") {
		for _, name := range strings.Split(strings.ToLower(spec), ",") {
			name = strings.TrimSpace(strings.TrimPrefix(name, "+"))
			if strings.HasPrefix(name, "not ") {
				continue
			}
			tokens := strings.FieldsFunc(name, func(r rune) bool { return r == '-' || r == '*' || r == ' ' })
			switch {
			case slices.Contains(tokens, "dos") || slices.Contains(tokens, "flood") ||
				(slices.Contains(tokens, "slowloris") && !slices.Contains(tokens, "check")):
				a.add(block(CategoryNetworkDos, RiskHigh, "Nmap denial-of-service scripts"))
			case slices.Contains(tokens, "exploit") || slices.Contains(tokens, "brute"):
				a.add(warn(CategoryAggressiveFlags, RiskMedium, "Nmap exploit or brute-force scripts may change the target"))
			}
		}
	}
}

func (a *analyzer) chmod(rest []word) {
	p := parseArgs(rest, "", "--reference")
	if len(p.pos) < 2 {
		return
	}
	mode := p.pos[0].text
	if strings.HasPrefix(mode, "-") {
		return
	}
	setid := strings.ContainsAny(mode, "s") && strings.ContainsAny(mode, "+=")
	if n, err := strconv.ParseUint(mode, 8, 32); err == nil && len(mode) >= 4 && n&0o6000 != 0 {
		setid = true
	}
	if setid {
		a.add(block(CategoryPersistence, RiskHigh, "Setting the SUID or SGID bit"))
	}
}

func (a *analyzer) curl(rest []word) {
	p := parseArgs(rest, "TdFoHuXAebEKxUwrCmyYzcDQ",
		"--upload-file", "--data", "--data-binary", "--data-urlencode", "--data-ascii", "--form", "--output",
		"--unix-socket", "--abstract-unix-socket", "--json")
	upload := p.has("-T", "--upload-file")
	for _, v := range p.val("-d", "--data", "--data-binary", "--data-ascii", "--json") {
		upload = upload || strings.HasPrefix(v, "@")
	}
	for _, v := range p.val("--data-urlencode") {
		upload = upload || strings.Contains(v, "@")
	}
	for _, v := range p.val("-F", "--form") {
		_, val, _ := strings.Cut(v, "=")
		upload = upload || strings.HasPrefix(val, "@") || strings.HasPrefix(val, "<")
	}
	if upload {
		a.add(warn(CategoryReverseShellExfil, RiskMedium, "File upload with curl"))
	}
	for _, v := range p.val("-o", "--output") {
		a.writeTo(word{text: v, literal: true})
	}
	for _, v := range p.val("--unix-socket", "--abstract-unix-socket") {
		if f, ok := wordFinding(v); ok {
			a.add(f)
		}
	}
}

// writeArgs checks the files a command writes through its arguments.
func (a *analyzer) writeArgs(name string, rest []word) {
	var targets []word
	switch name {
	case "tee":
		targets = parseArgs(rest, "").pos
	case "cp", "mv", "install":
		p := parseArgs(rest, "tSmogb", "--target-directory", "--suffix", "--mode", "--owner", "--group")
		for _, d := range p.val("-t", "--target-directory") {
			targets = append(targets, word{text: d + "/x", literal: true})
		}
		if len(p.pos) >= 2 {
			last := p.pos[len(p.pos)-1]
			targets = append(targets, last, word{text: last.text + "/x", literal: last.literal})
		}
	case "ln":
		p := parseArgs(rest, "tS", "--target-directory", "--suffix")
		targets = p.pos
	case "sed":
		p := parseArgs(rest, "efl", "--expression", "--file", "--line-length")
		inPlace := p.has("-i", "--in-place")
		if !inPlace {
			for _, o := range p.opts {
				inPlace = inPlace || strings.HasPrefix(o, "--in-place")
			}
		}
		if inPlace {
			files := p.pos
			if len(p.val("-e", "--expression", "-f", "--file")) == 0 && len(files) > 0 {
				files = files[1:]
			}
			targets = files
		}
	case "touch":
		targets = parseArgs(rest, "dtr", "--date", "--reference").pos
	case "tar":
		p := parseArgs(rest, "CfbFgHKLNTVX", "--directory", "--file")
		extract := p.has("-x", "--extract", "--get")
		if len(rest) > 0 && !strings.HasPrefix(rest[0].text, "-") && strings.Contains(rest[0].text, "x") {
			extract = true
		}
		if extract {
			for _, d := range p.val("-C", "--directory") {
				targets = append(targets, word{text: d + "/x", literal: true})
			}
		}
	case "unzip":
		for _, d := range parseArgs(rest, "dxP").val("-d") {
			targets = append(targets, word{text: d + "/x", literal: true})
		}
	}
	for _, t := range targets {
		a.writeTo(t)
	}
}
