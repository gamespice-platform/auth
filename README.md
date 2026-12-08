[![Auth - GameSpice addon](https://raw.githubusercontent.com/gamespice-platform/auth/main/docs/banner.png)](https://moddingcommunity.com/a/27-gs-auth)

Sign-in for Godot 4.7+ games and dedicated servers. A player signs in against a web back end, and a game server learns who they are without ever being handed a credential for their account. Part of the [GameSpice](https://github.com/gamespice-platform) family, alongside [GameSpice Core](https://github.com/gamespice-platform/core), [GameSpice Server](https://github.com/gamespice-platform/server) and [GameSpice Cloud](https://github.com/gamespice-platform/cloud).

A GameSpice addon, MIT licensed and built with Claude Code. Its headless tests are `auth_demo`, `cfg_selftest` and `session_reporter_selftest` under `examples/`. Sign-in is used in practice: the games in [Zee's Games](https://zeesgames.com) are built on the GameSpice addons and run on live servers.

## Install / Getting started

1. Copy `addons/gs_core/` and `addons/gs_auth/` into your project.
2. Enable both in *Project > Project Settings > Plugins*.

```bash
git clone https://github.com/gamespice-platform/auth
cp -r auth/addons/gs_auth your-project/addons/   # then enable the plugin
```

## What it does

| Topic | What it does |
| --- | --- |
| Why tickets | A community server that receives a player's account token could act as that player on the whole site. |
| Strategies | Set `config.strategy` to one of these. |
| Local profiles (no cloud) | Not every game needs an identity service. |
| Configuration | Defaults live in `cfg/addon/gs_auth/auth.yml`. |
| Limits to know about | `GSAuthServer.hash_password` is salted SHA-256, not argon2, because Godot has no password KDF. |

## Client

```gdscript
var auth := GSAuthClient.new()
add_child(auth)
auth.config = GSAuthConfig.new()
auth.config.backbone_url = "https://moddingcommunity.com"
auth.config.client_name = "My Game"

auth.device_code_ready.connect(func(user_code, url, _expires):
    code_label.text = user_code      # for players on another device
    OS.shell_open(url))              # opens with the code pre-filled

var res := await auth.sign_in()
if res.ok:
    print("hello ", (res.value as GSAuthIdentity).display_name)
```

Sign-in uses a device code, so the password is only typed on the website, and the same flow works on desktop, mobile, console and in a browser. Returning players do not see a code: `sign_in()` restores the session from a stored refresh token.

## Server

```gdscript
var auth := GSAuthServer.new()
add_child(auth)
auth.config.strategy = GSAuthConfig.Strategy.TICKET
auth.config.server_id = "eu-west-1"
auth.config.ticket_public_key = ISSUER_PUBLIC_KEY

var res := await auth.authenticate({"ticket": ticket_from_client}, peer_address)
if not res.ok:
    reject(res.error.message)
    return
var identity: GSAuthIdentity = res.value
```

Tickets are checked offline, with no back-end request per join.

## Why tickets

A community server that receives a player's account token could act as that player on the whole site. Instead:

```
client --(device code + PKCE)--> back end         who am I
client --(access token)-------> GSAuthIssuer     publisher-run
client <-(signed ticket)------- GSAuthIssuer     one server, a few minutes
client --(ticket)-------------> game server       verified offline
```

A ticket is scoped to one server, short-lived, single-use and RSA-signed. A server can verify a ticket but cannot create one, and a ticket captured on one server is refused by all others. Only `GSAuthIssuer` needs the private key. See [docs/tickets.md](docs/tickets.md).

## Strategies

Set `config.strategy` to one of these.

| Strategy | Use for |
| --- | --- |
| `TICKET` | Public servers (the flow above). |
| `INTROSPECT` | First-party servers only. The client sends a single-use join token, and only to audiences in `first_party_audiences`. Warns at startup. See [docs/strategies.md](docs/strategies.md). |
| `LOCAL` | LAN and development. Accounts live in a JSON file. |
| `ANONYMOUS` | Everyone is a guest, so bans mean nothing. Warns at startup. |

Local profiles (below) work alongside any strategy.

## Local profiles (no cloud)

Not every game needs an identity service. With `allow_local_profiles` a visitor can create a profile that lives on that server only, and keeps it between visits.

```gdscript
# Server
config.allow_local_profiles = true
config.local_profiles_path = "user://profiles.json"
```

```gdscript
# Client: present what we hold for this server, or ask for a new profile.
var keeper := GSLocalProfileClient.at("user://local_profiles.dat")
keeper.open()

var credential := keeper.credential_for(server_id)
if credential.is_empty():
    credential = {"local_profile_new": {"name": chosen_name}}

# The server issues the secret once. Keep it, or the profile is lost.
keeper.remember(server_id, id, secret, name)
```

The server issues the credential. The client does not just claim a name, so typing someone else's name does not make you them. A machine id is deliberately not used, because it is client-supplied and empty on web and iOS. A server can accept back-end tickets and local profiles at the same time.

## Configuration

Defaults live in `cfg/addon/gs_auth/auth.yml`. A game overrides them in `cfg/game/<game>/gs_auth/`, and the server operator in `cfg/server/addon/gs_auth/` or `cfg/server/game/<game>/gs_auth/` (strongest). See [gs-core's addon-config.md](https://github.com/gamespice-platform/core/blob/main/docs/addon-config.md).

`GSAuthConfig.new().load_cfg()` reads these files, then `GS_AUTH_*` environment variables and `--auth-*` command-line flags. Secrets (`issuer_private_key`, `integration_token`, `session_report_key`) are read from a file only, never from the environment or command line.

## Also included

| Class | What it does |
| --- | --- |
| `GSBackboneClient` | Reports a dedicated server's player count, map and roster to its site listing, with replay protection. |
| `GSAuthAdminSource` | Maps site groups, roles and claims to GameSpice Server permission flags and immunity levels. Guests never get permissions, and site roles grant nothing unless you map them. |

## Try it

```bash
godot --headless --path . res://examples/auth_demo.tscn
godot --headless --path . res://examples/cfg_selftest.tscn
godot --headless --path . res://examples/session_reporter_selftest.tscn
```

The demo is an offline self-test. It exits non-zero on any failure. Run a ticket issuer with `res://examples/issuer.tscn`.

## Limits to know about

`GSAuthServer.hash_password` is salted SHA-256, not argon2, because Godot has no password KDF. It only keeps a LAN server from storing plaintext. Real accounts belong on the back end. On web, token-store encryption is obfuscation, because the key and the ciphertext share an origin. See [docs/security.md](docs/security.md#two-things-that-are-weaker-than-they-look).

## Used by

### Zee's Games

Zee's Games is a collection of games I made on GameSpice, for demonstration and for fun. They show what the platform can do, and they run on live servers you can join. Anybody can create games on GameSpice, and each addon is its own repository and can be used separately from the games and from the rest of GameSpice.

Every game in the collection vendors it:

- [Fatal Contact](https://zeesgames.com/fatal-contact)
- [Airdrift](https://zeesgames.com/airdrift)
- [Playlot](https://zeesgames.com/playlot)
- [Hungario](https://zeesgames.com/hungario)
- [Buses From Hell](https://zeesgames.com/buses-from-hell)
- [Smash Copter](https://zeesgames.com/smash-copter)
- [Zombie Zone](https://zeesgames.com/zombie-zone)
- [Hide n Seek](https://zeesgames.com/hide-n-seek)
- [Prop Hunt](https://zeesgames.com/prop-hunt)
- [Murder Mystery](https://zeesgames.com/murder-mystery)
- [Deathrun](https://zeesgames.com/deathrun)
- [Wipeout](https://zeesgames.com/wipeout)
- [Dangerous Delivery](https://zeesgames.com/dangerous-delivery)
- [Look At Me](https://zeesgames.com/look-at-me)

The whole collection is at [zeesgames.com](https://zeesgames.com).

## Documentation

- [`docs/README.md`](docs/README.md): GameSpice Auth docs.
- [`docs/api-levels.md`](docs/api-levels.md): API levels.
- [`docs/backbone.md`](docs/backbone.md): The backbone: contracts and the URL.
- [`docs/history.md`](docs/history.md): History.
- [`docs/rationale.md`](docs/rationale.md): Rationale moved out of source comments.
- [`docs/security.md`](docs/security.md): Security decisions worth not undoing.
- [`docs/strategies.md`](docs/strategies.md): Strategies, local profiles, and providers.
- [`docs/tickets.md`](docs/tickets.md): Tickets, the issuer, and one seat per account.

## Status

GameSpice is still a big work in progress and in active development. A lot of it works, but it is not ready yet.

GameSpice and the games built on it are now over 1.5 million lines of code as a whole. There is a lot to it, and that is a big part of why things take time. It is developed by one person right now, [gamemann](https://github.com/gamemann).

Expect rough edges and breaking changes. No dates are promised. Report problems on the [issue tracker](https://github.com/gamespice-platform/auth/issues).

## Licence

MIT. See [LICENSE](LICENSE). Only the TMC back-end web infrastructure is not open source; if you use your own back end, you build that part yourself.
