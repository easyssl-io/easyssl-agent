# Changelog

Every release of the easySSL Agent, newest first. `scripts/release.sh` tags
no version this file has no entry for.

## 0.3.3

Built against `easyssl-contract` 0.2.10. The Agent keeps checking in while it
installs Certificates, however long that takes, so a host with many of them no
longer reads as Offline meanwhile. Stopping the service waits for an
installation under way, which is asked to stop and put back what it changed, as
before.

## 0.3.2

Built against `easyssl-contract` 0.2.10. Pressing Enter at the question
`plugins install` asks now installs, and so does the question about the Plugins
a reactivated host lacks. Without a terminal nothing is installed unless `--yes`
is given, as before.

## 0.3.1

Built against `easyssl-contract` 0.2.10. The installer can install the Agent
under another command and product name, for example `gossl-agent`, for whoever
offers easySSL under a name of their own. The command, its service, the shell
completion and every text then use them, and the output of a command that
succeeds no longer names the Server's address or the directories, which stay;
`status` still does. A host keeps the
name it was installed with until the installer runs there again and offers the
new one, which it does only when it is asked to: the default is no, or
`--rename` without a terminal. The installer refuses a name that another program
or service of the host has, and a host whose Agent belongs to another brand.
If a reboot cuts the renaming short, the Agent under the new name waits while the
one under the earlier name is still installed, so the two never run at once.

The install command's variables no longer start with `EASYSSL_`:
`REGISTRATION_KEY`, `REACTIVATION_TOKEN`, `AGENT_NAME`, `AGENT_LANG` and
`AGENT_PLUGINS`. The earlier names still work.

Installing again on a host offers the language chosen there before, instead of
the one the install command carries in `AGENT_LANG`.

`/etc/easyssl/config.json` no longer keeps the Organization's name, only its id.
`status`, `uninstall` and a repeated install ask the Server for the name, and
show the id alone when it does not answer.

## 0.3.0

Built against `easyssl-contract` 0.2.9. `uninstall` says, before it asks, how
many Certificates are deployed through this Agent and which will stop renewing
and sending notifications because no other active Agent is linked to them. With
`--yes` it prints them and goes on, and when the Server cannot say, it says so.
`update` downloads and checks the new Agent and every Plugin it updates before
replacing any of them, then replaces them together and puts all the previous
builds back if the new Agent does not stay up. A Plugin that could not be
updated no longer leaves a new Agent that refuses it.

A host can update its Agent and Plugins by itself every night. The installer
asks, with yes as the default, and turns it on when there is no terminal to ask
on; `--auto-update=false` leaves it off, and `easyssl-agent config
auto-update on` or `off` changes it later. A host already registered keeps it
off until then.
Builds that were rolled back are not tried again until the Server offers
others. `status` and the inventory say whether it is on and how the last update
ended.

Commands were renamed, and the old names are gone: `plugin` is now `plugins`,
`encryption-password` is `encryption-passwords`, and `language` and
`completion` are under `config`, beside `auto-update`. `easyssl-agent` alone
lists every command with what it does. `run`, which the service runs, still
works and is no longer listed. An `update` from an earlier version still
finishes on this one.

Tab completion asks the installed Agent on every Tab instead of listing its
commands in the shell's file, so shells already open follow an update. Those
open since before the update to this version need reopening once. It also
completes the language codes, which `config language --help` now lists, and
`on` and `off`.

## 0.2.15

Built against `easyssl-contract` 0.2.8. When a `deploy` or `relocate` is
stopped, whatever the Plugin left running, such as an install script of
`generic-cli`, is killed as soon as the Plugin has ended, so it can no longer
change the host after the Deployment is reported failed, nor overlap the next
one.

## 0.2.14

Built against `easyssl-contract` 0.2.8. A `discover` answer larger than
256 KiB is trimmed to whole installation points, with a warning naming those
left out, instead of being refused whole. A `deploy` or `relocate` is stopped
with `SIGTERM` and 30 seconds for the Plugin to put back what it changed before
its process group is killed, and after a `relocate` stopped that way `migrate`
lists the lines that may now name the copies. Host files (certificates,
certbot, cron and systemd files) are read only when regular and at most 1 MiB,
so a FIFO or a device can no longer block a Deployment or exhaust memory.
`migrate` copies a key once per certificate it is paired with, and quotes the
directory and lineage in the suggested `certbot delete`.

## 0.2.13

Built against `easyssl-contract` 0.2.6. Every request to the Server, the API
calls, the event stream, the Marketplace catalog and artifact downloads,
refuses a redirect that leaves the Server's origin, not only one that changes
the scheme, so a request body is never resent to another host. `migrate` asks
the Plugins again, after the confirmation and after writing the copies, what
each line it changes reads, and stops when certbot renewed a source in the
meantime instead of putting the previous certificate back in service. After a
migration, `certbot delete` is no longer suggested for a lineage while a Plugin
failed or warned that it could not read part of the configuration; the advice
names those Plugins and says to check the lineage first.

## 0.2.12

Built against `easyssl-contract` 0.2.6. `migrate` makes every directory it
creates under `/etc/ssl/easyssl` root's, with the source directory's group and
its mode less write for group and others, and sets each copy's owner and mode
on the open file, so the user who owns a certbot lineage can no longer have
root change the mode of another file; a lineage a user owns now migrates. The
inventory fingerprint hashes each Plugin's answers with their object members
sorted, so a Plugin that prints them in another order on each run no longer
makes the Server ask for the whole inventory at every check-in.

## 0.2.11

Built against `easyssl-contract` 0.2.6, with Go 1.26.12, which fixes
GO-2026-7037, GO-2026-7049, GO-2026-7051 and GO-2026-7052 in `net/http` and
GO-2026-7039 in `mime/multipart`. No change in what it does.

## 0.2.10

Built against `easyssl-contract` 0.2.6. Installs tab completion of
`easyssl-agent` for bash, zsh and fish: `register` installs it unless
`--completion=false` is given, and `easyssl-agent completion install|remove`
adds or deletes it later. `easyssl-agent migrate` starts each certbot
certificate in its list with a dash, its numbered files under it.

## 0.2.9

Built against `easyssl-contract` 0.2.6. `easyssl-agent migrate` no longer
offers to move a certificate whose configuration lines the Plugin reports
incompletely (more than it sends), so it copies nothing it cannot finish; it
says so and how to proceed instead.

## 0.2.8

Built against `easyssl-contract` 0.2.5. No change in behavior: a comment
records why the encryption of a shared key passes no nonce (AES-GCM with a
random nonce drawn for each), so the security scan accepts it.

## 0.2.7

Built against `easyssl-contract` 0.2.5. Shares a private key with other Agents
through Encryption passwords the Server never receives:
`easyssl-agent encryption-password generate|add|show|list|remove`, the
`encrypt_key` and `retrieve_encrypted_key` commands, and the passwords'
fingerprints in the inventory. The password is echoed as it is typed at its
prompt, adding one the host already has says so, and Ctrl+C ends every
`[y/N]` prompt.

## 0.2.6

Built against `easyssl-contract` 0.2.4, whose masking of private keys replaces
the Agent's own copy. The text left in place of a key no longer names the Agent,
since the Server now applies the same masking.

## 0.2.5

Built against `easyssl-contract` 0.2.3. A command's help runs without root
also after a flag that takes a value (`register --server <url> --help`): the
root check reads the arguments with the command's own flags.

## 0.2.4

Built against `easyssl-contract` 0.2.3.

- `easyssl-agent migrate` asks the Plugins to leave a note on each
  configuration line they change, in the host's language: "now managed by
  easySSL; check nothing else here still uses /etc/letsencrypt".
- The warnings on a path another ACME client manages read the same for one
  path or several ("Certbot manages `/etc/letsencrypt`, …"), since the web
  console lists several paths under one copy.
- Every command's `-help` prints its usage and what it does, and lists flags
  only when it has some; a command's help runs without root.

## 0.2.3

- Built with Go 1.26.11, which fixes GO-2026-6859 in `net/http`.
- `easyssl-agent update` and `plugin update` hold a host-wide lock while they
  change the installed builds, so a second one refuses at once instead of
  overwriting the first's kept build, which could leave no working Agent to
  roll back to.

## 0.2.2

- `easyssl-agent update` updates the Agent to the build the Server's catalog
  offers, checking its SHA-256 and that it runs before swapping it in, keeping
  the previous build and putting it back if the service does not check in on
  the new one; then it updates the Plugins. `--agent-only` leaves the Plugins
  alone, `--check` only says what would change, and an older build is never
  taken. It refuses, before replacing anything, an Agent build that would
  refuse an installed Plugin. Built against `easyssl-contract` 0.2.1, whose
  catalog names the Agent build.
- `easyssl-agent plugin update [name...]` installs the catalog's build of each
  installed Plugin whose bytes differ; one the catalog no longer offers, or
  offers at a lower version, is left as it is unless `--allow-downgrade` is
  passed. The plan shows each Plugin's installed and offered versions.
- A Plugin build on a contract this Agent does not run is never downloaded:
  `update` and `plugin update` leave it and say it needs a newer Agent, and
  `plugin install` refuses it, like any Plugin it could not install, before
  asking to authorize the install. The refusal names the contract this Agent
  speaks and the ones it runs.
- `easyssl-agent plugin list` and `plugin catalog` show each Plugin's contract
  version; `plugin catalog` no longer prints the party.
- `easyssl-agent version` prints the version alone; `--contract` the contract
  version it speaks, `--contracts` the ones it runs a Plugin built against.
- A Server that no longer speaks this Agent's contract version is reported as
  such: `easyssl-agent status` says the Agent is refused and to run
  `sudo easyssl-agent update`, the service logs it at error level, and its
  systemd status line says so, instead of reading as unreachable or healthy.
- `easyssl-agent uninstall` also removes the builds `update` keeps beside the
  binary, `easyssl-agent.prev` and `easyssl-agent.new`.

## 0.2.1

Fixes in what 0.2.0 added.

- A Target path with `..` after a symlink (`/opt/alias/../x`) is checked where
  the kernel opens it: it was checked as if `..` applied to the name, so a
  Deployment into certbot's directories through such a path was not refused.
- `easyssl-agent migrate` checks the directories of copies an earlier run left,
  and reuses only a file that is exactly the copy (not a symlink, same owner,
  group and mode), before the confirmation and again before changing any
  configuration.
- `easyssl-agent migrate` no longer hangs when `/etc/ssl/easyssl` or a
  certificate's directory there is not a directory; it says why and stops.

## 0.2.0

Built against `easyssl-contract` 0.2.0. It still runs 0.1 Plugins, and a
Server answers it and 0.1 Agents alike.

- Knows the directories other ACME clients manage (certbot's, read from its
  systemd units, cron jobs and `cli.ini`, and acme.sh's, dehydrated's and
  lego's defaults): a discovered certificate there carries a warning and is
  not suggested, and a Deployment there is refused before any Plugin runs.
- Adds `easyssl-agent migrate`, which moves the certificates such a client
  manages into `/etc/ssl/easyssl` and points the web server at the copies
  through the Plugin's `relocate`, after confirming each move, so easySSL can
  take over their renewal. It names a Plugin too old to relocate.
- Refuses a destination directory a non-root user could change before writing
  a private key into it.
- Ctrl+C at an interactive prompt ends the command.

## 0.1.0

The first release, built against `easyssl-contract` 0.1.0.

- Installed by the Server's install script, it runs as a service under
  systemd, OpenRC, runit or sysvinit.
- Registers with an Organization's registration key, or with a reactivation
  token for a deactivated Agent, then checks in, runs the commands the Server
  queues, and reports the host's inventory.
- Generates each private key on the host and sends the Server only CSRs; no
  private key leaves the host.
- Installs Plugins from the Server's catalog after checking each one's
  SHA-256, and runs them to discover and deploy Certificates.
- An interactive CLI (`register`, `run`, `status`, `uninstall`, `plugin`,
  `language`) in English and Spanish.
- Source-available under the Functional Source License (FSL-1.1-ALv2), which
  becomes Apache-2.0 two years after each release.
