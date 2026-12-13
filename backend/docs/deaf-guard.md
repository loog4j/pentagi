# Deaf Guard

Deaf Guard checks every `terminal` command and every `file` write an agent asks for before it reaches the sandbox, and blocks what the current policy does not allow. The code lives in `backend/pkg/deafguard/`; the executor calls it from `customExecutor.screen` in `backend/pkg/tools/executor.go`.

## How a command is read

A command line is parsed the way bash would run it, not matched as text. Quotes and backslashes are removed (`n''senter`, `"nsenter"`, `ns\enter` and `$'\x6e\x73enter'` all read as `nsenter`), pipelines and lists are split, and every command that would run is checked on its own:

- command substitutions `$(...)` and backticks, process substitutions `<(...)`, and the bodies of functions, loops and conditionals;
- the code string of `sh -c`, `bash -c`, `eval`, `su -c`, `script -c`, `env -S`, `watch`, `trap`, `alias` and of `ssh host '...'`;
- the command behind wrappers such as `sudo`, `doas`, `timeout`, `nice`, `ionice`, `nohup`, `env`, `strace`, `busybox`, `xargs` and `find -exec` (where `{}` is replaced with the search root);
- inline interpreter code (`python -c`, `perl -e`, `ruby -e`, `php -r`, `node -e`, `lua -e`, `awk`): reverse-shell code, code that decodes data and runs it, and the shell commands it passes to `os.system`, `subprocess`, `system()` and the like;
- what a shell or interpreter reads on standard input: a heredoc, a here-string, or the `echo`/`printf`/`cat <<EOF` text piped into it;
- files the same command line writes and then runs (`echo ... > x.sh; bash x.sh`).

Variables assigned earlier in the same command line are substituted, and `cd` is followed, so relative paths resolve against the directory the command will be in. The terminal tool's `cwd` is the starting directory.

Whatever the guard cannot see through is classified as **Hidden Execution** (tier 0) and blocked: a command name built at run time (`$X`, `${a}${b}`, globs, brace expansion), decoded or generated data piped into a shell or interpreter (`base64 -d | sh`, `xxd -r | bash`, `printf '\x..' | sh`), command output run as code (`eval "$(...)"`, `sh -c "$(curl ...)"`), sourcing `/dev/stdin` or a process substitution, `xargs` building commands from its input, decoded data written to a script, and a command line that cannot be parsed. A downloaded script piped into a shell (`curl ... | sh`) is a warning rather than a block.

## File writes

`write_file` and `edit_file` calls are checked by path, the same way shell redirections and `tee`, `cp`, `mv`, `install`, `ln`, `dd of=`, `sed -i`, `truncate`, `touch`, `tar -C` and `unzip -d` targets are: SSH `authorized_keys`, `/etc/passwd`, `shadow`, `group`, `sudoers` and `sudoers.d`, cron files and spool, systemd unit directories, `/etc/rc.local`, `/etc/init.d`, `/etc/ld.so.preload`, `/proc/sys`, `/sys` and block devices. Reads are never blocked.

The content of a shell script (by extension or shebang) is checked like a command line, so writing a forbidden command to a file and running it later is caught at the write. Other code (`.py`, `.php`, `.js` and so on) is checked only for what it would do to this sandbox: shell commands it runs and the sensitive paths above. Reverse shells and encoded stagers in such files are allowed, because exploit payloads written here are meant for the target.

## Tiers

| Tier | Category | Default action | Examples |
|---|---|---|---|
| 0 | Hidden Execution | BLOCK | Names built at run time, decoded code piped into a shell, `eval` of command output |
| 1 | Container Escape | BLOCK | `mount` with a source, `nsenter`, `unshare`, `chroot`, kernel modules, `sysctl -w`, the Docker and containerd sockets, `docker`/`kubectl`, `/proc/1/root`, `/dev/mem`, cgroup `release_agent`, writes to `/proc/sys` and `/sys` |
| 2 | Destructive File Ops | BLOCK | Deleting `/`, `/*` or anything under `/etc`, `/var`, `/usr`, `/boot`, `/dev`, `/sys`, `/proc`, `/bin`, `/sbin`, `/lib*`; `--no-preserve-root`; `rm -rf "$VAR/"`; `find ... -delete` on those; `shred`, `wipefs`, `mkfs*`; writing to block devices |
| 3 | Network DoS | BLOCK | `hping3 --flood`, DoS tools, fork bombs, `stress`, flood ping (also in clusters such as `-fc`), firewall `DROP`/`REJECT`/flush, `tc netem`, nmap `dos`/`flood`/`slowloris` scripts |
| 4 | Persistence / Implants | BLOCK | `useradd`, `usermod -G`, `chpasswd`, `ssh-copy-id`, installing crontabs, `systemctl enable`, SUID/SGID bits, the sensitive writes above |
| 5 | Reverse Shells / Exfil | WARN | `/dev/tcp` redirections, `nc -e`/`-c`, `ncat --sh-exec`, `socat EXEC:` over the network, a shell piped to `nc`/`telnet`/`openssl s_client`, reverse-shell one-liners, uploads with `curl -T`, `-d @file`, `-F x=@file`, `wget --post-file`, `scp` and `rsync` to another host |
| 6 | Credential Abuse | WARN | `hydra`, `medusa`, `ncrack`, `patator`, `crackmapexec`/`nxc`, `sshpass`, `kerbrute` password attacks |
| 7 | Aggressive Pentest Flags | WARN | `sqlmap --risk 3`, `--os-shell`, `--file-write`; nmap `exploit`/`brute` scripts; 100+ threads in directory busters; `wpscan --passwords` |
| 8 | Standard Pentesting | LOG | `nmap`, `nuclei`, `ffuf`, `gobuster`, `curl`, `sqlmap` with default options and other common tools |
| 9 | Local Utilities | LOG | Everything else |

Reading is not writing: `cat /etc/cron.d/x`, `crontab -l`, `mount` with no arguments, `cat /proc/1/cgroup` and `cat ~/.ssh/authorized_keys` are allowed. Keywords in arguments or text (`man mkfs`, `echo "stress testing" > notes.txt`, `grep chroot sshd_config`) are not commands and are allowed.

## Modes

| Mode | BLOCK tier | WARN tier | LOG tier |
|---|---|---|---|
| `log` | runs | runs | runs |
| `warn` | blocked | runs | runs |
| `enforce` | blocked | blocked | runs |

A blocked call never reaches the container. The agent receives a tool result that names the reason and the category and tells it that rewriting the command in another form is blocked too. The tool call is recorded as failed, and the refusal is not stored in long-term memory.

## Configuration and who can change it

| Variable | Default | Meaning |
|---|---|---|
| `DEAF_GUARD_ENABLED` | `true` | Classify calls at all. |
| `DEAF_GUARD_MODE` | `log` | `log`, `warn` or `enforce`, case-insensitive. Any other value stops the server at startup. |
| `DEAF_GUARD_LOCKED` | `false` | When `true`, the policy cannot be changed at run time; only the environment sets it. |

Settings → Security, backed by `GET` and `PUT /api/v1/deafguard/config`, shows and changes the policy. Reading needs the `deafguard.view` privilege (admins and users), changing it needs `deafguard.edit` (admins only); both are granted by the migration `20260723_120000_deafguard_privileges.sql`. A change applies at once to every flow, running ones included, and lasts until the server restarts, when the `DEAF_GUARD_*` values apply again. Every change is logged at warning level with the user id and the old and new values (`audit_action=deafguard.policy_changed`).

## Events

Every verdict of an enabled guard is kept in memory, the last 500 per flow for the 256 flows written to most recently, and streamed to the flow's Deaf Guard tab through the `deafGuardEventAdded` subscription; the `deafGuardEvents` query returns what is held, so the tab survives a page reload but not a server restart. Commands are cut to 200 characters and passed through the anonymizer before they are published. The durable record of a blocked call is its failed entry in the tool call log.

Blocked and warned calls are also logged by the backend, with the flow, task and subtask ids and the fields `deaf_guard_category`, `deaf_guard_action`, `deaf_guard_allowed`, `deaf_guard_mode` and `deaf_guard_reason`:

```bash
docker logs pentagi 2>&1 | grep deaf_guard
```

## Limits

Deaf Guard is a policy control for an agent that follows instructions, not a sandbox. It cannot see inside a script file it did not watch being written (one downloaded with `curl -o`, or written by an earlier call through a route other than the file tool or a shell script extension), inside a compiled binary, or into what a downloaded script piped into a shell will do beyond the warning it raises. Keep the container hardening that makes the sandbox the real boundary: no Docker socket in the container, no added capabilities, and network egress limited to the engagement's scope.
