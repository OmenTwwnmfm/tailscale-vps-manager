# tailscale-vps-manager

Zero-public-port manager for a VPS: the management plane (SSH + 1Panel dashboard) is reachable only over Tailscale and invisible to the internet; public apps go through Cloudflare Tunnel, also without opening any inbound port.

> Status: **v0.3.3 experimental (pre-release; earlier automated tests ran on two hosts and the new updater has Linux fixture regression coverage, but live deployment acceptance is incomplete)**. Release status and assets: [v0.3.3 Release](https://github.com/OmenTwwnmfm/tailscale-vps-manager/releases/tag/v0.3.3); `main` is a development branch, not an accepted release. This is an English summary — **the Chinese [README.md](README.md) is authoritative**; if the two disagree, follow the Chinese text. Security reports: [SECURITY.md](SECURITY.md). Contributing: [CONTRIBUTING.md](CONTRIBUTING.md).

## Main menu

![TVM menu preview (VERSION 0.3.3, program update action, demo state)](docs/menu-preview.svg)

The image shows **demo state**, not a real-server screenshot. It is generated from the real menu renderer, `VERSION` and the runtime version label, without reading server configuration or changing firewall rules. After menu/version changes, run `python3 tools/generate-menu-preview.py`; `python3 -B tools/generate-menu-preview.py --check` and the tests detect stale previews.

Same language as the sibling vbm/vhm projects: boxed sections, a persistent status line, read-only actions separated from changes, two-digit numbering (one- and two-digit input equivalent). In an interactive terminal, the main menu and action pages clear and redraw instead of appending menus; action results remain visible until Enter returns to the main menu or `0` exits. Piped input or redirected output does not clear or pause. There is no suggested “next step” arrow: an unlocked server does not necessarily need setup again. Sections: `01 · View (read-only)` [01]–[06], `02 · Full setup wizard` [08] one-click full setup / [09] Tailscale install, login & configure / [10] bind SSH to the tailnet / [11] advertise this VPS as an exit node / [12] Cloudflare Tunnel install & configure / [13] public-app ingress, `03 · Lock-down flow (changes firewall)` [14] lock / [15] confirm / [16] unlock, `04 · Maintenance` [07] check/update program / [17] repair / [18] uninstall, [00] exit. Single items enter their step independently; [08] runs the whole chain. The status line follows the guard state (pending shows the rollback countdown and points to [15]; confirmed shows the backend; a corrupt state says so instead of guessing). Subcommands (`status`/`audit`/`lock`/`confirm`/`unlock`/`repair`/`uninstall`, …) are unchanged.

The Chinese quick-start command now installs the full dependency set, preserves locally modified configuration with `UCF_FORCE_CONFFOLD=1` and `Dpkg::Options::="--force-confold"`, stops subsequent installation commands on failure, and opens the menu when successful. Package binaries can still be updated; review and merge necessary changes from new default configurations later. Other prompts are not automatically answered. The installation command also handles existing directories, preserving configuration and runtime data.

## How it works

Menu `[11]` advertises this VPS as an exit node: `sudo tvm tailscale exit-node status|on|off`. Enabling requires confirmation, persists IPv4/IPv6 forwarding, and verifies both advertised default routes without resetting other preferences. Approve the node in the Tailscale web admin (unless auto-approved), then select it separately on each client. Disabling withdraws the advertisement and preserves forwarding settings. A nonempty tailnet TCP port whitelist also limits FORWARD and blocks enabling this general-purpose exit. See [exit-node instructions](docs/出口节点.md); approval and real client internet access need separate verification.

```
Public inbound:  all rejected (INPUT default DROP after locking)
Management:      Tailscale (WireGuard) -> SSH / 1Panel, bound to the tailnet address only
Public apps:     Cloudflare Tunnel (cloudflared dials out) -> public services
Files:           tailnet-only WebDAV (bound to the tailnet address)
```

Locking switches the firewall (iptables or nftables, including Docker published-port forwarding) to "tailnet inbound only + default DROP". A guard takes a snapshot first, writes pending state, arms a rollback timer (systemd timer + boot-time fallback), and only then applies rules. You must run `tvm confirm` from a **new** tailnet connection created after locking; otherwise it rolls back automatically when the confirmation window expires. Auditing classifies listeners, firewall rulesets, and DNAT/REDIRECT/fwd/dup publishing rules; anything it cannot determine is reported as "cannot determine", never as clean.


## Quick start (zero background)

From a fresh Ubuntu/Debian VPS to zero public inbound ports: (0) verify the provider rescue console/VNC opens — your back door; (1) install the Tailscale app on your phone/computer and sign in; (2) install tvm on the server (`git clone` to `/opt/tailscale-vps-manager`, `sudo bash ./run.sh help`); (3) run the one-shot wizard `sudo tvm setup all` and press Enter through recommended defaults (only dangerous confirmations need typing `yes`; `s` skips optional steps; only typing `0` exits/returns, errors stay on the current step for retry, progress is saved and resumable); after locking, open a **new** SSH connection over the tailnet and run `sudo --preserve-env=SSH_CONNECTION tvm confirm` (otherwise it auto-rolls back); (4) verify with `sudo tvm audit` plus an external port scan. FAQ: expired auth link → retry with `r` on the same step; locked out → wait for rollback or rescue-console `sudo tvm unlock`; confirm rejected → it must be a connection created after locking; panel unreachable → use the tailnet address; wizard interrupted → re-run `sudo tvm setup all`. Full details in the Chinese README (authoritative).

### Tailscale exit nodes

TVM menu [11] can advertise this VPS as an exit node. Each other device still needs to select it in its own Tailscale client, and the node must be approved in the admin console unless auto-approved. Use a separate VPS for [Tailscale internet egress](https://tailscale.com/kb/1103/exit-nodes) if possible. A nonempty `TSM_TAILNET_PORTS` allowlist applies to both INPUT and FORWARD. Allowing only SSH and panel ports blocks ordinary web and UDP traffic. Keep the management allowlist in place. See the [setup and rollback guide (Chinese)](docs/出口节点.md).

## Maintainer signing public key

TVM uses a dedicated Ed25519 SSH signing key, separate from VBM and VHM. Public key: [maintainer-signing.pub](docs/maintainer-signing.pub). Fingerprint:

```text
SHA256:SsXM5w5ceggTS2jIItprVFrhQS1RmnO5L0xzSlDmoc8
```

Before installing the trusted key, compare the fingerprint character-for-character with the [maintainer profile's TVM key](https://github.com/OmenTwwnmfm#tvm-maintainer-signing-key). See the [signing guide](docs/维护者签名.md) for verification and readiness status. The GitHub Signing Key matches the public key in this repository. Version v0.3.3 checks an existing manifest against its Git commit, then rechecks the selected release, file contents and permissions before writing. See the [program installation and update guide](docs/程序安装与更新.md).

## Setup wizard (round 40)

Menu 02 · Full setup wizard: [08] one-click, [09] Tailscale, [10] SSH binding, [11] exit node, [12] Tunnel, [13] public-app ingress; subcommands `tailscale install|login|hostname|set|key-expiry|reauth|logout`, `setup all|sshd|panel|whitelist|cloudflared|app`, `tunnel install|login|create|ingress-add|ingress-remove|service`. Flow: install Tailscale → browser-authorized login → bind SSH/1Panel to the tailnet → tailnet port whitelist → lock + confirm → cloudflared/Tunnel → public-app ingress → final audit; progress is persisted (`setup.state`) and resumable, completed steps are re-verified against live state before skipping (round 44: sshd binding, panel listen class, whitelist config, app ingress; round 45: whitelist re-verified against the guard effective set when locked — a config/effective mismatch is reported as not-yet-effective requiring unlock→lock, cloudflared credentials-file existence, app routes re-checked against the hard-block rules; the audit step always re-runs). Ingress hard-blocks management ports/domains (actual sshd/panel ports included; panel config ports only from trusted `server:`-section keys, junk keys never disable the common-port fail-closed; numeric-suffix tokens like panel1/admin2 blocked; unparseable ssh.socket fails closed in ingress/whitelist/lock) and refuses to rewrite configs containing dangerous existing routes or forms outside the whitelist grammar (inside the whitelist, `path`/`originRequest` are preserved in route semantics — "lossless" does not keep ingress-section comments and normalizes top-level block order; see the whitelist section); add/remove both check for unparseable YAML. Optional steps distinguish `n` confirmed-not-needed from `s` skipped-unfinished in the receipt; space input is not Enter. All production cloudflared calls pin `HOME=/root`. Round 46: install curl starts with `-q` (no `.curlrc` TLS weakening) and production calls neutralize `APT_CONFIG`/`TUNNEL_*` env redirection; quoted/space-before-colon `ingress` top keys are refused by all three rewrite gates (no duplicate top key); only `http_status:404` is a discardable catch-all (non-404 counts as a public route); panel config ports are trusted only in generator form — illegal YAML (tab indent, flow `{port=...}`, root sequence) never yields a known port. Round 47: production external commands run with an `env -i` allowlist environment (pinned PATH/HOME, proxy/SSL/DBUS redirection variables never inherited — configure proxies in root-owned apt/dnf system config instead), entry points pin the global PATH and strip exported functions/`LD_*`/`BASH_ENV`. Round 48: production entry points re-exec themselves once under `env -i` with an allowlist environment, so all external commands — including directly invoked systemd-run/iptables/nft/ss/ip/awk/grep/date/stat/sha256sum/flock/getent — inherit only that allowlist (`XTABLES_LOCKFILE`/`TZ`/`GLIBC_TUNABLES`/`MALLOC_*`/`OPENSSL_CONF`/`NLSPATH`/`LOCPATH` and exported-function impersonation of `set`/`builtin`/`exec`/`dirname` are sealed as a class; shebang/wrapper strip `BASH_ENV`/`LD_*` before bash starts, pin PATH, use `bash --posix`, and the wrapper strips `BASH_FUNC_*` via `env -i`); ingress root shapes are classified fail-closed as a whole class (uniform indent after `---`, multi-line/anchored/tagged flow roots, anchored/tagged keys, multi-line ingress flow values, anchor+alias values, case-variant keys — all three rewrite gates refuse, no duplicate keys or broken configs); panel config subkey layers are classified whole-file (anchor/tag/escape/merge/case-variant keys in the server/flow sections, undefined aliases or duplicate keys elsewhere void the file; any untrusted file among several, symlinks called out explicitly, keeps the common-port fail-closed). Round 48 also: ingress parsing only trusts real ingress-section entries — hostname/service inside other sections, nested maps/flows, block scalars or quoted strings is inert text, never parsed as a route, never blocking duplicate checks and never promoted into a real public route by a rewrite (classifier and hostname counts use the same section scope); panel configs with unpaired quoted keys, a sequence before the server port, duplicate first keys in a sequence item, dotted anchor/alias names, illegal plain scalars, or a port nested inside a flow map void the whole file with a reason and keep the common-port fail-closed. Round 49: entry environment is parsed NUL-separated (`/proc/self/environ`, `env -0` fallback) so newline values (including a newline cwd) cannot loop forever, duplicate env entries are folded by re-exec, control characters in `SSH_CONNECTION`/`SUDO_USER` are dropped and in `TSM_*` rejected, and a hostile parent kills itself with `kill -KILL` after the clean child runs; ingress alias/anchor/tag/scalar/nested-sequence entries and case-variant or duplicate section keys are classifier-undecidable across block, flow and flow-root forms with no_public/dangerous/unsupported gates in the same scope and add never silently dropping entries; panel nested ports void the file consistently across block/flow/flow-root forms, key colons require space/EOL (quoted flow keys stay legal), block scalar headers are fully validated, and plain-scalar indicator-plus-tab forms void the file. **Interpreter process boundary (round 49)**: the interpreter process (the shebang interpreter itself (`/usr/bin/env`)) is started by the kernel with the caller's environment, so its ld.so environment (`LD_PRELOAD`/`LD_AUDIT`/`LD_TRACE_LOADED_OBJECTS` — the last makes ld.so print the library list and exit 0 without running the script, a fake success) acts before env can parse `-u` flags and cannot be stripped by the script; this is outside the stripping scope, on the same level as running bash directly, and relies on sudo `env_delete` (sudo strips `LD_*` by default) or a clean systemd environment. What code can cover is covered: within the shebang length limit, `-u LD_TRACE_LOADED_OBJECTS` now protects the bash process itself. Round 50: panel colon-rest checks use an explicit tab test (t-leading legal values are no longer falsely rejected, space-then-tab is never trusted, plain-scalar mid tabs void the file); block-style cross-line flow ingress entries (including cross-line `originRequest`) are classifier-undecidable with no_public/dangerous/unsupported/panel-cross-check gates in the same fail-closed scope and add never bypassing the precheck; the shebang PATH is shortened to the four system directories so both `-u LD_DEBUG` and `-u LD_TRACE_LOADED_OBJECTS` fit, `OriginRequest` case variants are detected in the same scope, and `tunnel create` parent symlink checks cover relative-path ancestors. Round 51: panel key-side tabs and flow-port trailing tabs void the whole panel file (panel key/value regexes narrowed to literal spaces; tabs inside quotes/block scalars/comments stay legal); ingress field flow values with anchor+tag double prefixes or verbatim `!<...>` tags are classifier-undecidable when cross-line with bastionMode/proxyType still detected, and top-level `originRequest` bastionMode/proxyType is rejected by the no_public/dangerous/unsupported/panel-cross-check gates in the same scope as entry-level originRequest. Round 52: indirect originRequest forms (alias/anchor+alias values, merge keys in the subtree) and proxyType empty/prefix-alone/alias values are rejected by the same four gates; panel files containing non-printable YAML control characters void the whole file; unclosed or glued top-level originRequest flow is classifier-marked. Round 53: explicit-key originRequest/merge keys in flow entries are classified after stripping the `?` prefix (unsupported field scan recognizes the same form, `?` inside values is not stripped); explicit-key split lines and escaped quoted keys for mode keys inside originRequest subtrees are classifier-undecidable as a whole; panel files containing C1 controls, U+FFFE/U+FFFF, LS/PS, or invalid UTF-8 bytes void the whole file (mid-file BOM and normal UTF-8 stay legal); illegal anchor names and trailing garbage after a closed flow root are rejected by the same four gates. Round 54: glued explicit merge keys (`?<<:`) inside originRequest flow subtrees and flow roots are recognized (literal `?<<` inside values stays legal); explicit-key split lines in origin flow with anchor/tag modifiers or key comments are classifier-undecidable as a whole; escaped double-quoted proxyType values fail closed as mode-present (single-quoted values are decoded for doubled quotes and compared exactly, visible non-socks values stay legal); trailing garbage after a cross-line ingress flow closes is rejected by the same four gates. Round 55: cross-line flow comment handling fixed at the root — merge-key/explicit-split/escaped-key forms with comments between tokens (`{?<< # c` newline `: *a}`, `{? # c` newline `proxyType` newline `: socks}`) are judged after quote-aware per-line comment stripping, rejected by the same four gates at top level, nested, second-field, entry and flow-root positions; classifier/mode-key/top-key scans strip comments quote-aware too (a mode key after a quoted note value `"a # b"` is no longer hidden, quoted hostname/service values containing `#` and normal commented originRequest subtrees stay legal); modifier-plus-`?` illegal forms fail closed. Round 56: comment/quote state machines fixed as a class — a cross-line quoted scalar's closing line starting with `#` no longer swallows a following proxyType/bastionMode/merge key (mode-key detection strips comments over the whole segment with cross-line quote state; normal cross-line quoted notes and block-scalar text stay legal), comment-only values (`ingress: # routes`, entry `- # route`) are treated as empty instead of falsely rejected (management routes and real values after the comment are still detected), plain-scalar mid indicators (`a- "b`, `a{ "b`, `a:"b`, etc.) no longer falsely open a quote and report a mode key (scalar_start is set only at genuine scalar-start positions across all three stripping state machines and their siblings; `#` inside a genuine quoted scalar and quote-reversal hiding stay rejected), and indented garbage after a closed originRequest flow plus comment fails closed. Round 57: block-scalar content with an unclosed quote no longer falsely rejects the config — whole-file comment stripping and the top-key scan recognize block scalar headers (chomping/explicit indent/trailing comment/anchor-tag prefixes) and skip content lines by exact content indentation, so unclosed quotes and mode-key text inside block content stay inert (an entry-level note still refuses auto-rewrite under the existing extra-field rule), scanner segment sets are not blanked a second time, and the panel scan uses the same exact content indentation; real mode keys/management routes after a block, mode keys after fake headers (`|x`, etc.), under-indented real keys, and illegal block headers inside flow stay detected and rejected, and a normal note block scalar plus a public route can still be added. Round 58: the origin scanner's block-scalar arming grammar now matches bk_parse — bare headers take the prev-key column as parent (comments/blank lines/anchor-tag-only lines do not clear it, a lone `-` parents at the dash column, a parentless bare header does not arm), and sequence-item-key/`-`-header/double-dash/quoted-space-key/dotted-key/space-key/colon-key headers no longer leak mode-key text into the origin segment set as a false socks-proxy; whole-file stripping and the top-key scan use the same grammar and top-level space/colon/dotted keys no longer report unclassified; the panel scan is deliberately not aligned the same way — bare headers and dotted/space/colon/double-dash non-generator forms still void the whole panel file fail-closed; fake headers, under-indented real keys, mode keys and management routes after a block, and illegal block headers inside flow stay rejected, and a top-level originRequest in the new header forms plus a public route can still be added. Round 59: block-scalar arming context fixed at the root — a bare header in the same column as its prev-key (`|1`/`|2` same-column, after an empty sequence-item key, a lone `-`, or an anchor/tag-only line; entry originRequest; top-level non-origin unclosed quotes) is no longer falsely rejected, and a real sibling key after same-column arming is still detected; a deeper-indented key/dash header after a non-empty scalar, closed flow, or non-empty sequence item (space/dotted/quoted keys, sequence-item keys, `- &a`, `- -`; invalid YAML) no longer arms, its content stays visible and the classifier reports undecidable across all four gates with add refusing to write, while sibling-column headers, nesting under empty values, sequence siblings, and sibling headers after plain/quoted/flow multiline continuations stay legal; a same-column bare header after a pseudo-empty key (A15) and double anchor/tag property lines do not arm. Round 60: a header dedented to a non-ancestor intermediate column after a non-empty node (nested tls column, after alias/tag values, dash headers, nested sequences, after a block sequence item, key headers at the dash column after a sequence-item key or item, after block/bare-scalar nodes, an A15 intermediate-column pseudo-empty key plus same-column bare header, and the entry-originRequest form; invalid YAML) no longer arms and hides its content — all three bk_parse copies carry an ancestor-frame stack (legal positions are only a same-kind same-column sibling/dedent to an ancestor frame, a child of an empty-value frame including intermediate-column nesting under an empty value and indentless sequences, and a same-column bare-scalar continuation), so intermediate-column or same-column wrong-kind headers do not arm, pseudo-empty keys do not set prev, nodes do not replace the stack, and whole-file stripping marks `block-context` for the classifier across all four gates with add leaving the file unchanged, while dedent to an ancestor sibling column, sequence siblings, and same-column siblings stay legal; a sibling header after a standalone closing line of a multiline quoted scalar or a sequence-item-key flow value is no longer falsely rejected — the scanner segment copy treats quote/flow continuation and closing lines inertly in the same scope as whole-file stripping was_clean (the closing line does not replace the opening node ancestor stack, and merge/escaped/split keys are checked over the whole segment at close), with single quotes, tls nesting, entry originRequest, and standalone sequence-item closings in the same scope, while a real mode key, deeper header, or intermediate-column header after the closing line stays rejected.

Capability boundaries: official apt/dnf repo packages preferred (exact commands confirmed before running), official install script / binary only with explicit risk disclosure and confirmation; post-install version/service verification; no silent upgrades. **No Tailscale/Cloudflare API keys or account credentials are held** — authorization happens in your browser; the wizard only initiates official commands and verifies by read-back. sshd binding writes drop-ins (standalone or ssh.socket) with backup, reload, new-session verification and automatic rollback; explicit public `ListenAddress` lines are refused for manual removal. 1Panel is detected and guided (bind/allowlist) with read-back, never edited internally; absent 1Panel is reported and skipped. Ingress add/remove validates, restarts and reads back with rollback, and hard-blocks management-plane entries (SSH/1Panel ports and hostnames, Vaultwarden). Tailnet port whitelist (`TSM_TAILNET_PORTS`): empty keeps the legacy all-ports tailnet rule (migration default); non-empty restricts locked INPUT/FORWARD tailnet TCP ports to the set, must include the SSH port, takes effect only via unlock→lock pending/confirm (effective set persisted in guard state and bound into the state_format=2 evidence — a stripped/malformed field is evidence-insufficient, forged sets fail closed on the read path; repair/bootcheck re-apply the state set; the old set is validated against the state/actual SSH port, so changing `TSM_SSH_PORT` does not brick confirm/repair), and the wizard emits a tag/port least-privilege ACL template to paste into the admin console (no credentials held, nothing submitted). Locking still uses the existing guard flow and `confirm` still requires a new tailnet connection. Real-machine verification is still pending for actual installs, browser authorization, reauth interruption, sshd rebinding, 1Panel binding, and Tunnel connectivity (see the Chinese README).

## Tunnel config whitelist grammar

tvm auto-editing/auditing of the cloudflared config (`tunnel ingress-add`/`ingress-remove`/`ingress-list`/`tunnel status`, panel cross-check, wizard read-back) accepts only a **whitelist grammar**: the tvm-generated form plus the standard Cloudflare documentation form. Anything else is rejected fail-closed with a **line number and a fix hint** (for example "line N: flow style is not supported, rewrite as one `- hostname:` / `service:` item per line"), and the file is left unchanged. **This limits only tvm's auto-edit/audit scope; cloudflared itself is unaffected** — a config outside the whitelist still runs under cloudflared, just edit its ingress manually (or convert it to the standard form using the line hints, then use tvm).

Whitelist grammar summary:

- Plain UTF-8 text, LF line endings, no tabs/control characters/BOM; blank lines, comment lines and trailing comments are allowed.
- Top-level keys at column 0, one per line, no duplicates, exact case, only `tunnel`, `credentials-file` (plain scalar or same-line simple quoted value), `ingress`, `originRequest`, `warp-routing`. Unknown top-level keys are rejected — including legitimate cloudflared keys such as `logfile`, `url`, `token`: remove/move the key to use tvm auto-editing, or keep it and edit ingress manually.
- `warp-routing` contains exactly `  enabled: true/false`; `originRequest` (2-space indent at top level, 6-space inside an entry) allows only the official flat-scalar subkeys `connectTimeout`/`tlsTimeout`/`tcpKeepAlive`/`noHappyEyeballs`/`keepAliveConnections`/`keepAliveTimeout`/`httpHostHeader`/`originServerName`/`matchSNItoHost`/`caPool`/`noTLSVerify`/`disableChunkedEncoding`/`bastionMode`/`proxyAddress`/`proxyPort`/`proxyType`/`http2Origin`, no duplicates; nested blocks such as `access`/`ipRules` are outside the whitelist (keep them = manual editing).
- `ingress` entries start with 2-space `  - hostname: <host>`, fields at 4 spaces: `service` (required), `path` (optional), `originRequest` (optional), no duplicate fields; the last entry is exactly the catch-all `  - service: http_status:404` with nothing after it; duplicate hostname+path entries are rejected, while the same hostname with different `path` values is allowed and add/remove preserve `path`/`originRequest` losslessly — "lossless" is scoped to route semantics (hostname/service/path/originRequest subkey values are kept); comments inside the ingress section (including trailing entry comments) are not preserved, and top-level block order is normalized (the ingress section is rewritten at the end of the file, entry field order normalized).
- Values are spaceless plain scalars (restricted charset) or same-line simple single/double quotes (no backslash escapes, no doubled single quotes); exactly one space after the colon, no trailing spaces, only a trailing comment may follow a value; boolean/duration/integer subkeys take plain standard forms only (for example `true`, `30s`).
- Always rejected: flow style `{}`/`[]`, anchors/aliases/tags, merge keys `<<`, explicit keys `?`, block scalars `|`/`>`, quoted/escaped keys or values, duplicate keys, tab indentation, unknown keys, multiline scalars, inconsistent indentation, document markers/multiple documents, trailing garbage — anything outside the whitelist.
- Inside the whitelist, management-plane hard blocks still apply: hostname/service hitting the 1Panel/SSH/Vaultwarden management plane, `proxyType: socks`, `bastionMode: true`, `warp-routing enabled: true`, and `bastion`/`socks-proxy` services are refused auto-rewrite / never reported clean; the `tunnel status` report judges every route against the same management-plane rules (actual panel/SSH ports, management hostname tokens), marking hits `[警告]` (warning; unverified ssh.socket cases `[未核实]`) with a non-zero exit instead of `[正常]` (normal), while ordinary public routes still report `[正常]`.

Manual conversion: fix line by line using the rejection hints — expand flow entries into `- hostname:`/`service:` lines, expand anchors/aliases to literal values, expand merge keys into standard keys, rewrite block scalars as same-line plain scalars, unquote keys, remove or move unknown top-level keys, normalize indentation (top level column 0, entries 2 spaces, fields 4 spaces, entry originRequest subkeys 6 spaces), and end ingress with the catch-all; then re-check with `tvm tunnel status` before add/remove. Subcommand interfaces are unchanged.

## Install — step 1: install and verify

Prerequisites: the VPS provider's rescue console/VNC verified to work (Tailscale install/login can be done by the setup wizard; before locking, key expiry must be disabled and SSH reachable over the tailnet), and `sudo` (or a root shell without the `sudo` prefixes). The repo must live in a root-owned path not writable by others (the installer refuses to run as root from a user-writable directory).

> Install the fixed signed tag `v0.3.3` below; check the [GitHub Release](https://github.com/OmenTwwnmfm/tailscale-vps-manager/releases/tag/v0.3.3) for publication status. Cloning `main` is development trial use. A signed release establishes provenance, not successful live deployment acceptance; do not use it for production locking without validation. If the release or tag is unavailable, wait rather than bypass verification.

```bash
# Dependencies (Ubuntu/Debian package names; both iptables and
# nftables tools are required, python3 is a hard dependency.
# Tailscale can be installed/logged in separately or via the setup wizard.)
sudo apt-get update &&
sudo env UCF_FORCE_CONFFOLD=1 \
  apt-get -o Dpkg::Options::="--force-confold" install -y \
  git iptables nftables iproute2 util-linux coreutils procps python3 \
  ca-certificates curl openssh-client diffutils tar gzip findutils grep sed mawk sudo
# systemd and openssh-server are journey prerequisites (install first if absent);
# cloudflared and rclone+apache2-utils are optional per-feature

# Verify the pinned key fingerprint against the maintainer profile first.
TAG=v0.3.3 &&
STAGE=$(sudo mktemp -d /opt/.tvm-source.XXXXXXXX) &&
printf 'OmenTwwnmfm ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL05OqbXWnQrGD6ORaR2spqA8Sa55TuQTzm9N+M9AOsE\n' | sudo tee "$STAGE/allowed_signers" >/dev/null &&
sudo chmod 600 "$STAGE/allowed_signers" &&
sudo git clone --branch "$TAG" https://github.com/OmenTwwnmfm/tailscale-vps-manager.git "$STAGE/source" &&
sudo git -C "$STAGE/source" -c gpg.format=ssh -c gpg.ssh.allowedSignersFile="$STAGE/allowed_signers" verify-tag "$TAG" &&
sudo test -f "$STAGE/source/scripts/tvm-program.py" &&
sudo bash "$STAGE/source/run.sh" install /opt/tailscale-vps-manager


```

The installer preserves existing configuration. If neither tvm.conf nor legacy tsm.conf exists and customization is needed, create a config using /opt/tailscale-vps-manager/scripts/tvm.conf.example as a reference. Edit existing configuration with sudoedit.

Do **not** lock yet: step 2 (rebinding sshd/panel to the tailnet) must come first, then step 3 (first lock).

Dependencies: bash, iptables **and** nftables tools (both backends must be checkable for the first lock), iproute2 (`ss`/`ip`), util-linux (`flock`), coreutils, grep/sed/awk/findutils, and python3 (hard dependency for locking). `git` and `ssh-keygen` are required for signed installation/updates; other local commands do not depend on network checks; cloudflared and rclone+`htpasswd` (apache2-utils) are optional per feature. systemd is recommended for the rollback timer and boot-time re-apply; without it, locking degrades to a nohup timer and does not survive reboot, with an explicit warning.

### Step 1 alternative: verifying and installing release assets (copy-paste)

`sha256sum -c SHA256SUMS` only proves the download is not corrupted — `SHA256SUMS` ships in the same channel as the assets, so whoever can replace an asset can replace the checksum too. Authenticity comes from the signed tag plus a two-channel fingerprint check. Set `TAG` to the actual release tag and run all of this before executing anything as root:

```bash
TAG=v0.3.3
mkdir -p ~/tvm-download && cd ~/tvm-download
curl -fLO "https://github.com/OmenTwwnmfm/tailscale-vps-manager/releases/download/$TAG/tailscale-vps-manager-$TAG.tar.gz"
curl -fLO "https://github.com/OmenTwwnmfm/tailscale-vps-manager/releases/download/$TAG/SHA256SUMS"
# Only the tarball downloaded: verify only its line (the zip
# line is neither failed nor verified; verify all only if
# both assets were downloaded).
awk -v f="tailscale-vps-manager-$TAG.tar.gz" '$2==f' SHA256SUMS | sha256sum -c -
sha256sum "tailscale-vps-manager-$TAG.tar.gz" | tee pinned.sha256
# Pin the hash; re-check it right before extracting (TOCTOU).

git clone --branch "$TAG" https://github.com/OmenTwwnmfm/tailscale-vps-manager.git ~/tvm-verify
cd ~/tvm-verify
ssh-keygen -lf docs/maintainer-signing.pub
awk '{print $2" "$3}' docs/maintainer-allowed-signers | ssh-keygen -lf -
# Both SHA256:<fingerprint> outputs must match each other AND the
# fingerprint published on https://github.com/OmenTwwnmfm .
# Any mismatch: stop, do not install, report via SECURITY.md.
# During key rotation allowed-signers may hold old+new lines:
# check each; the verify-tag signer fingerprint must be a
# currently published one (retired keys only vouch for
# releases made before retirement).
git -c gpg.ssh.allowedSignersFile=docs/maintainer-allowed-signers verify-tag "$TAG"
# Expect: Good "git" signature for <maintainer> with ED25519 key SHA256:<same fingerprint>

cd ~/tvm-download
sha256sum -c pinned.sha256   # must still match the pinned hash
tar -xzf "tailscale-vps-manager-$TAG.tar.gz"
diff -r --exclude=.git ~/tvm-verify "tailscale-vps-manager-$TAG"
# No output = asset content is pinned to the signed tag. Any diff: stop.
# diff ignores symlink targets and mode bits; check separately:
find "tailscale-vps-manager-$TAG" -type l -print   # must print nothing
diff <(cd ~/tvm-verify && find . -path ./.git -prune -o -type f -perm /111 -print | sort) \
     <(cd "tailscale-vps-manager-$TAG" && find . -type f -perm /111 -print | sort)
# No output = executable-bit sets match. Any mismatch: stop.

# This asset-copy flow is for a first install only. For an existing
# directory, use the data-preserving standalone installer above.
# Unlock pending/confirmed guards before installation (see Upgrading).
if sudo test -e /opt/tailscale-vps-manager || sudo test -L /opt/tailscale-vps-manager; then
  echo '[Stopped] Install directory exists; use the standalone installer above.' >&2
else
  sudo install -d -m 755 /opt/tailscale-vps-manager &&
  sudo cp -a "tailscale-vps-manager-$TAG/." /opt/tailscale-vps-manager/ &&
  sudo chown -R root:root /opt/tailscale-vps-manager &&
  sudo chmod -R go-w /opt/tailscale-vps-manager &&
  sudo find /opt/tailscale-vps-manager -type d -exec chmod 755 {} + &&
  sudo bash /opt/tailscale-vps-manager/run.sh help &&
  sudo tvm status
fi
# Configuration is optional; follow the instructions above to create or
# edit it. Existing configuration is preserved.
```

Download assets only from the matching GitHub Release and complete the hash, signed-tag and source-tree checks above. If the release is unavailable, wait; a `main` snapshot is not a release asset. Do not run assets of unknown origin as root. Never overwrite scripts while pending/confirmed (see Safety boundaries). Then continue with step 2 (rebinding) and step 3 (first lock) below.

### Step 2: rebinding sshd and the 1Panel panel to the tailnet (before locking, do not skip)

The lock preconditions require sshd listening on a tailnet address (or Tailscale SSH enabled). Keep your current session and the rescue console open; verify a new connection before dropping the old one.

```bash
tailscale ip -4                 # your tailnet IPv4, below: <tailnet-ip>
systemctl status ssh.socket     # active = Ubuntu socket activation
sudo ss -tlnp | grep -E ':22\b'
```

Socket activation: write a drop-in that clears the default listeners and binds only the tailnet address, then reload and restart the socket:

```bash
sudo install -d -m 755 /etc/systemd/system/ssh.socket.d
sudo tee /etc/systemd/system/ssh.socket.d/tailnet-only.conf >/dev/null <<'EOF'
[Socket]
ListenStream=
ListenStream=<tailnet-ip>:22
FreeBind=true
EOF
sudo systemctl daemon-reload
sudo systemctl restart ssh.socket   # drops connections via this socket
sudo ss -tlnp | grep -E ':22\b'    # only <tailnet-ip>:22 must remain
# From another tailnet device, verify a NEW login works.
```

`FreeBind=true` lets the socket bind before the tailnet address exists at boot. Rollback: delete the drop-in, `daemon-reload`, restart `ssh.socket`. The SSH binding check parses the `ssh.socket` unit and its drop-ins (`ListenStream=` reset semantics, `Service=` must map to the ssh/sshd service) and cross-checks the live systemd-held listener in `ss`, so this journey passes `sudo tvm vhm`/`lock` once the restart takes effect; a stale public listener, an unparsable mapping, or a leftover public `ListenAddress` in sshd_config is still rejected. Alternatively disable socket activation (`sudo systemctl disable --now ssh.socket && sudo systemctl enable --now ssh`) and use the plain-sshd path below — a disabled/masked, not-running socket's declarations are ignored (its default public declaration is not non-compliant, and a tailnet drop-in on a disabled socket does not satisfy compliance); enabled-but-not-started is still judged by its declaration, and active counts even if disabled. When a socket declaration is trusted, any undeclared public/private systemd-held listener on any port is non-compliant (other socket-activated public services fail closed under this rule).

Plain sshd (no socket activation): `ListenAddress` accumulates across lines, so existing `0.0.0.0`/public lines must be removed, not just appended to:

```bash
sudo grep -RnE '^[[:space:]]*ListenAddress' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ 2>/dev/null
sudo cp -a /etc/ssh/sshd_config "/etc/ssh/sshd_config.bak-$(date +%F)"
sudo install -d -m 755 /etc/ssh/sshd_config.d
printf 'ListenAddress %s\n' '<tailnet-ip>' | sudo tee /etc/ssh/sshd_config.d/10-tailnet-only.conf >/dev/null
sudo sshd -t                    # must pass before reload
sudo systemctl reload ssh       # service name is sshd on RHEL-family
sudo ss -tlnp | grep -E ':22\b'
```

Without socket activation, sshd may fail to bind at boot before tailscaled creates the address; prefer socket activation with `FreeBind`, or order sshd after `tailscaled.service` and verify reboot reachability on a test machine. If you use 1Panel, rebind the panel to the tailnet address the same way before locking.

### Step 3: first lock

```bash
sudo tvm status
sudo tvm audit
sudo tvm lock --dry-run
sudo tvm lock
# Disconnect, reconnect over the tailnet (must be a new connection), then:
sudo --preserve-env=SSH_CONNECTION tvm confirm
sudo tvm audit                 # verify, then also scan from outside
```

### Reading status / audit output

Run everything with `sudo` (read-only commands work without it, but listener processes and rulesets may be incomplete and conclusions degrade). Exit codes: `0` normal, `1` attention / not deployed / cannot determine, `2` exposed / non-compliant. `sudo tvm status` aggregates five sections (Tailscale + audit + tunnel + WebDAV + vhm); `sudo tvm audit` checks public exposure only (listeners + rulesets + DNAT/forwarding + guard consistency). Line labels: `[正常]`/`[提示]` (normal/hint) can be ignored; `[注意]`/`[警告]` (attention/warning — including coexisting managers and single-source tailnet downgrade, exit code at least 1) must each be explained; `[暴露]`/`[不一致]`/`[不合规]`/`[错误]` (exposed/inconsistent/non-compliant/error) must be fixed; `[无法判定]`/`[未核实]` (cannot determine/unverified) counts as not passed — evidence shortage is never reported as clean.

| When | Normal | Abnormal → next step |
|---|---|---|
| `status` before locking | Tailscale section: Running, online=1, tailnet address present, key expiry disabled | Not installed/Running/offline/no tailnet address/key expiry on: fix Tailscale first; `lock` will refuse. Exit 1 from tunnel/WebDAV/vhm sections is fine only if you can name the section and why |
| `audit` before locking | Exit 2 with `[暴露]` only for known public listeners (e.g. sshd/panel not yet rebound) — that is the pre-lock state, not a tool failure | `[无法判定]`: install iptables+nftables+python3, re-run with sudo; still undeterminable → do not lock. Unknown `[暴露]` process/port: identify it before locking |
| `lock --dry-run` | Plan plus "preflight all passed", exit 0 | Non-zero with per-item failures/degradations (poison, nohup, other-backend residue): fix and re-run; degradation means confirm will be rejected or locking will not survive reboot — do not force a real lock |
| `audit` after confirm | No `[暴露]`/`[无法判定]`/`[不一致]`, exit 0; or exit 1 with only explainable `[注意]` (Docker DNAT/41641 "blocked by lock, exposed on unlock", coexisting managers, single-source downgrade) | `[不一致]` (guard state vs rules diverged, boot unit missing, pending timer dead): follow the line's guidance (`sudo tvm repair` or `sudo tvm unlock`), do not re-lock. Still `[暴露]`: repair, re-check, unlock and investigate if it persists. Always also verify with an external port scan |
| Routine checks | Same as after confirm | New `[注意]`/`[暴露]` usually means a new service or Docker network: new bridge → `sudo tvm repair`; new public listener → rebind to tailnet or move behind the tunnel |

| `unlock --dry-run` | Restore/residue-cleanup plan plus "dry-run preflight passed", exit 0 | Non-zero: non-root, other backend undeterminable, damaged state, foreign snapshot — the same cases where a real unlock refuses or does not report full success |

### repair

`sudo tvm repair` fixes "locked but boot unit / rules drifted"; it never substitutes for `confirm` or `unlock`. Triggers: audit `[不一致]` for missing/damaged boot unit or incomplete lock rules, a Docker network created after locking (new bridge not in the allow set), or a dead rollback timer inside the pending window. Confirmed: re-applies drifted rules under the hold chain and reinstalls/verifies the boot unit. Pending: re-applies and re-arms for the remaining time (deadline is not extended); you must still `confirm` from a new tailnet connection. It refuses when not locked, on rollback-failed/damaged state, missing/corrupt snapshot or confirm baseline, or other-backend residue — follow its message (`audit`/`unlock`/rescue console) instead of retrying blindly. Without systemd it can only fix current rules and exits 1 (not fully repaired); with poison present, boot-unit reinstall fails with the culprit location until you clear it. Always re-run `sudo tvm audit` afterwards.

## Safety boundaries

- **Never locking the maintainer out is the first principle**: pre-lock checks require a working tailnet path and a confirmed rescue route; no snapshot, no lock; timeout means automatic rollback.
- **Rescue path**: if Tailscale or locking breaks SSH access, use the provider's web console/VNC and run `sudo tvm unlock` first (it also cleans up residue when state and rules have diverged). Verify the console works *before* locking. If `tvm unlock` itself cannot run, restore the firewall manually from the console, then disable the boot units so a reboot does not re-apply the lock:

  ```bash
  # iptables backend (repeat the same chain cleanup for ip6tables):
  sudo iptables -P INPUT ACCEPT
  sudo iptables -D INPUT -j TSM-LOCK; sudo iptables -F TSM-LOCK; sudo iptables -X TSM-LOCK
  sudo iptables -D DOCKER-USER -j TSM-FWD; sudo iptables -F TSM-FWD; sudo iptables -X TSM-FWD
  sudo iptables -D INPUT -j TSM-HOLD; sudo iptables -D FORWARD -j TSM-HOLD-FWD
  sudo iptables -F TSM-HOLD; sudo iptables -X TSM-HOLD
  sudo iptables -F TSM-HOLD-FWD; sudo iptables -X TSM-HOLD-FWD
  sudo ip6tables -P INPUT ACCEPT
  sudo ip6tables -D INPUT -j TSM-LOCK; sudo ip6tables -F TSM-LOCK; sudo ip6tables -X TSM-LOCK
  sudo ip6tables -D DOCKER-USER -j TSM-FWD; sudo ip6tables -F TSM-FWD; sudo ip6tables -X TSM-FWD
  sudo ip6tables -D INPUT -j TSM-HOLD; sudo ip6tables -D FORWARD -j TSM-HOLD-FWD
  sudo ip6tables -F TSM-HOLD; sudo ip6tables -X TSM-HOLD
  sudo ip6tables -F TSM-HOLD-FWD; sudo ip6tables -X TSM-HOLD-FWD
  # nftables backend instead:
  sudo nft delete table inet tsm
  sudo nft delete table inet tsmhold
  # Then stop the boot-time re-apply so the next reboot stays unlocked:
  sudo systemctl disable --now tsm-guard-rollback.timer tsm-guard-rollback.service
  sudo rm -f /etc/systemd/system/tsm-guard-rollback.timer \
             /etc/systemd/system/tsm-guard-rollback.service
  sudo systemctl daemon-reload
  ```

  After manual recovery, check `tailscaled` / `tailscale status`, fix the cause, and redo the migration order from the start; do not assume the machine is back to its pre-lock state without an external port scan.
- **Evidence binding**: pending/confirmed state is bound to the firewall snapshot by generation + sha256 (pending also binds the confirm baseline hash). `audit` verifies evidence at content level: a missing snapshot, generation/hash mismatch, or fully stripped evidence fields (including old-format state with no evidence marker, indistinguishable from stripping) is reported as `[不一致]` with exit code 2 — insufficient evidence is never reported clean. Boot-time bootcheck still re-applies the lock on evidence mismatch (it does not abandon zero-port for an evidence problem) but finishes red with terminal code 2. The recovery path is to investigate, `sudo tvm unlock`, then `lock` again to upgrade the evidence binding.
- **Cloudflare terminates TLS and sees plaintext.** Vaultwarden stays tailnet-only by default; the tunnel is only for genuinely public services.
- **Key expiry**: disable key expiry for the server node in the Tailscale admin console, or the management channel will break when the key expires.
- No UDP 41641: without inbound ports Tailscale works over DERP relays; zero-port wins over direct-connection latency.
- **DHCP exception**: lock rules allow DHCP client replies (UDP 67→68, DHCPv6 547→546) and essential ICMPv6 error/ND types, or address renewal and IPv6 neighbor discovery would break. This is the explicit exception to "zero public ports" — protocol replies only, no listening service.
- **route_localnet known limit**: auditing does not read `net.ipv4.conf.*.route_localnet`; if enabled, loopback-bound services may become reachable via DNAT/routing from other interfaces. Lock INPUT/FORWARD DROP still blocks ordinary public paths, but review the unlocked state, DNAT exceptions and forwarding rules manually; check `sysctl net.ipv4.conf.all.route_localnet` and per-interface values, and disable it unless Docker/k3s truly needs it.
- Version v0.3.3 supports signed program-only updates (see below). **Never overwrite the scripts while pending or confirmed**: unlock (or let the window roll back) first, upgrade, then lock and confirm again.
- Uninstall: `sudo tvm unlock` first, then `sudo tvm uninstall` for checklist-style cleanup. It refuses while either firewall backend still has TSM lock residue (or cannot be determined). It does not remove the repo directory, config, logs, the lock file, WebDAV data, Tailscale/cloudflared, or your sshd/panel binding changes.

## Upgrade

Version v0.3.3 supports `sudo bash ./run.sh install /opt/tailscale-vps-manager` from a separate verified source directory. It replaces program files, preserves configuration/state/snapshots/logs/application data and extra files, and backs up replaced program files. Existing directories without tags or Git metadata are supported. The published v0.3.0 tag remains unchanged and uses the old installer.

Once installed from v0.3.1 or a newer signed version, interactive `tvm` / `tvm menu` checks official signed release tags at startup. Type `yes` to update or `0` to skip and open the menu. Menu [07] and `tvm update` use the same flow; `tvm update --check` verifies without applying, and `tvm update status` is local only. Tags and all commits from the pinned cutover must verify against the external trust file, checked again before applying. Startup fetch timeout is 6 seconds, manual timeout 20 seconds, plus verification work. Network/signature failures retain the local console. Noninteractive starts and other subcommands do not trigger startup checks. Active/damaged guard states refuse replacement: unlock first. Successful updates reopen the new console without a second startup check. See [details and failure recovery limits](docs/程序安装与更新.md).

**Migrating from v0.3.0 or earlier:** unlock first, then use the installation command above or the [program installation guide](docs/程序安装与更新.md). After this one-time migration, startup prompts and menu [07] handle future updates. Existing tags remain unchanged.

**Hot-swap warning**: while pending (confirmation window) or confirmed (locked), **never overwrite/update the scripts in place**. The rollback timer, boot units and installed entry point all reference the current script path; swapping code inside the window can make rollback/re-apply run half-new half-old logic, and under confirmed state the boot re-apply logic would diverge from the snapshot semantics. Correct order: `sudo tvm unlock` first (or let the window roll back) → upgrade → `sudo tvm lock --dry-run` → `sudo tvm lock` → `confirm` from a new tailnet connection. Keep the old directory or note the old tag before upgrading so you can fall back and unlock with the old version.

## Support matrix

| Environment / scenario | Status |
|---|---|
| Ubuntu 26.10 (two test machines) | Verified at the 2026-12-13 scope (see below); current tree not re-run there |
| Other Linux distributions/versions | Not individually verified; CI runs ShellCheck + tests on ubuntu-22.04 and ubuntu-24.04, which is not real-machine lock verification |
| iptables / nftables | Both backends covered by logic and samples; first lock requires both toolsets unless state/snapshot prove the other was never used |
| systemd | Recommended for rollback timer and boot re-apply; without it, nohup degradation with explicit warning, no reboot survival |
| Docker published ports | Locked via DOCKER-USER/forward; macvlan/ipvlan passthrough networks are out of audit scope |

## Verification status — what is NOT yet verified

Verified (as of 2026-12-13): on two Ubuntu 26.10 test machines, the full Linux regression suite (7 test files at the time, 3228 assertions each, 0 failures; these results apply only to that revision) and 44 isolated-namespace integration checks per machine (real iptables/nftables snapshot/apply/restore, preserving other tools' rules, manual bootcheck re-apply, expired-pending rollback, nohup timed rollback; host firewall unchanged). That is isolated integration testing, **not** a production lock-down acceptance run.

Not yet verified on real machines — do not treat these as proven:

- `confirm` from a real Tailscale login with a new SSH session;
- systemd timer/service actually firing the rollback and boot-time re-apply (bootcheck was only invoked manually), including capturing the transient unit file verbatim;
- ssh.socket rebound to the tailnet address on a real machine (including disabled/activating state semantics);
- lock rules re-applied after an actual reboot;
- rule persistence across a Docker restart (DOCKER-USER/forward locking not overwritten by Docker reordering);
- external port scan confirming zero public exposure;
- real cloudflared tunnel state and ingress routing;
- signed program updates (since v0.3.1, startup yes/0 prompt and manual menu [07], preserving data);
- poison handling is exit A: if systemd configuration is poisoned, `confirm` is rejected and the lock only trial-runs until the window expires and rolls back; clear the poisoning and lock again to make it stick.

Other distributions/versions are not individually verified; CI runs ShellCheck and the test suite on ubuntu-22.04 and ubuntu-24.04, which is not a substitute for real-machine lock verification. First lock: use a machine with a rescue console, follow the migration order in the Chinese README, and verify with an external port scan.

## License

MIT (see LICENSE). Personally maintained, best-effort, no SLA.
