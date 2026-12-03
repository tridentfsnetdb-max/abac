# PostgreSQL fallback integration

This integration uses **KarthK's patched PostgreSQL**, one local database, and
one sequential ABAC runtime. It provides tool-independent connectivity and
agent identity for KarthK's existing ACL fallback. It does **not** guarantee
that every SQL operation reaches Cedar. Administrators and orchestration remain
trusted. Row filtering, masking, remote databases, remote MCP servers, and
independent concurrent runtimes sharing the agent login are outside this release.

See the [ABAC README](README.md) for managed runtime prerequisites and
[SECURITY.md](../SECURITY.md) for the overall boundary. Commands below start
from the workspace root unless a block explicitly changes directory. Examples
use database `postgres`, PostgreSQL login `agent`, and OS account `postgres`;
adjust paths, credentials, and the OS UID to your installation.

## Identity and connections

Only the administrator-configured PostgreSQL login `agent` takes the new path:

```text
psql / Python driver / LangChain SQL tool
    → PostgreSQL Unix socket, login agent
    → native ACL insufficient: KarthK fallback
    → existing ABAC IdentityController, read-only snapshot socket
    → Agent::"<active agent ID>" → Cedar
```

Other logins keep KarthK's existing `User::"<permission-check role>"` requests.
For a normal direct query by Alice, that is `User::"alice"`. PostgreSQL can use
different permission-check roles inside views and SECURITY DEFINER functions.
Agent-session detection uses the authenticated login, which does not change
with execution roles; it does not turn ordinary users who SET ROLE into agents.

The snapshot reader returns agent ID, invocation ID and generation. It exposes
no application context and accepts no activation, deactivation or mutation.
Linux SO_PEERCRED restricts readers to the configured PostgreSQL OS UID. The
socket is host-only, independent of the application's existing control socket,
and has mode 0660. Its parent group must permit PostgreSQL to connect.
The runtime creates and removes the reader socket. Provision its parent only;
an existing socket path is rejected so two runtimes cannot silently share it.
Do not remove a live runtime's socket to force another instance to start.

Every agent fallback reads an active identity **before** cache lookup. Inactive,
blocked, unavailable or malformed identity responses deny that fallback. A
cache miss constructs `Agent::"<ID>"` with existing database resource names,
uppercase actions such as `Action::"SELECT"`, and KarthK's date/day/IP context.
`for_agent()` context attributes are not forwarded to database requests.

The configured PostgreSQL socket is bound under `/run/abac/postgres` inside the
sandbox. The library sets PGHOST, PGPORT, PGDATABASE and PGUSER and clears
PGHOSTADDR, PGSERVICE and PGSERVICEFILE so inherited settings do not override
the local route; it sets PGSSLMODE to `disable` for this local Unix connection.
Tools with explicit URLs or connection parameters must use this same endpoint.
Tool SQL is unchanged; the library does not parse it or authorize it as a file.

## Build and provision

Build/install PostgreSQL from `postgres-cedar-auth`, including its
`contrib/pg_authorization` extension. This is a source fork, not an extension
that works with an arbitrary stock PostgreSQL installation. Build requirements
include a C toolchain, Bison, Flex, and libcurl development files. For example:

```sh
cd postgres-cedar-auth
./configure --prefix=/your/postgres/install
make -j4
make install
make -C contrib/pg_authorization
make -C contrib/pg_authorization install
cd ..
```

Run the server and administrative tools from that patched installation.
Initialize a cluster if needed and apply the following settings before starting
or restarting it; installing the extension alone does not replace a stock server.

Provision the socket directory administratively; for example, a setgid directory
owned by your runtime account and the PostgreSQL OS group:

```sh
sudo install -d -m 2770 -o "$USER" -g postgres /run/abac-db
```

Configure `postgresql.conf` before restarting PostgreSQL:

```conf
shared_preload_libraries = 'pg_authorization'
pg_authorization.cedar_agent_url = 'http://127.0.0.1:8180'
pg_authorization.agent_role = 'agent'
pg_authorization.agent_identity_socket = '/run/abac-db/identity.sock'
pg_authorization.agent_authentication_file = '/your/protected/evaluation-token'
pg_authorization.cache_ttl = 300
```

The credential file must be readable by PostgreSQL, regular, at most 4096 bytes,
not world-readable, and not group/world-writable (e.g. PostgreSQL-owned 0600).
It contains the evaluation token verbatim, optionally followed by a newline.
Keep it outside the sandbox. The three new agent settings are administrator-only
and reloadable; an empty `agent_role` disables the new path. Existing preload
requirements and ordinary-user settings remain unchanged.

Create the extension and a restricted login in the chosen database:

```sql
CREATE EXTENSION pg_authorization;
CREATE ROLE agent LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
    NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT CONNECT ON DATABASE postgres TO agent;
GRANT USAGE ON SCHEMA public TO agent;
```

Configure native authentication for this login, such as local SCRAM and a
password supplied through standard libpq credentials. Do not grant agent
table privileges, ownership, administrative role memberships, or another
login's credentials merely to make a tool work. CONNECT/schema USAGE are
intentional native bootstrap permissions; those operations can bypass Cedar.
Existing PUBLIC grants are inherited and remain a documented bypass.

## Cedar and application configuration

Build the local `cedar-agent` and load the combined examples:

```sh
cargo build --manifest-path cedar-agent/Cargo.toml
```

Before starting Cedar, set its existing Unix/admin token and a distinct database
evaluation token. The latter must match the protected PostgreSQL credential
file configured above:

```sh
export CEDAR_AGENT_AUTHENTICATION='replace-with-your-admin-token'
export CEDAR_AGENT_EVALUATION_AUTHENTICATION='replace-with-a-different-evaluation-token'
export CEDAR_AGENT_TRANSPORT=unix
export CEDAR_AGENT_SOCKET=/your/cedar-agent.sock
export CEDAR_AGENT_REQUIRE_AUTH=true

cedar-agent/target/debug/cedar-agent --addr 127.0.0.1 --port 8180 \
  --schema cedar-agent/abac_postgres_schema.json \
  --data cedar-agent/abac_postgres_data.json \
  --policies cedar-agent/abac_postgres_policies.json \
  --unix-socket "$CEDAR_AGENT_SOCKET"
```

Tokens are sent verbatim in `Authorization`; no `Bearer` prefix is added.
The evaluation token must be non-empty and different from the administrator
token. Evaluation credentials work only on
authorization, reject entity/policy overrides, and cannot access administration
routes. Legacy administrator APIs retain their existing authentication behavior;
keep the HTTP service and mutation endpoints outside the agent's reachable
network. In particular, an unauthenticated legacy API remains unauthenticated.

The PostgreSQL extension calls Cedar over host HTTP using
`pg_authorization.cedar_agent_url`; it does not use the Python client's Unix
transport settings. The managed application uses the authenticated Cedar Unix
socket. The database evaluation token is removed from the managed child's
environment; the host-only credential file must also stay outside its workspace
and external mounts. The legacy Unix/admin credential remains trusted control
configuration, not an evaluation-only credential.

Ordinary PostgreSQL users retain KarthK's unauthenticated HTTP client. Their
fallback requires a compatible legacy PDP deployment; configuring administrator
authentication still rejects those unauthenticated requests, as it did before.
This integration does not add ordinary-user credentials or change that behavior.

The combined schema preserves filesystem/network types and legacy database
actions, and adds the uppercase actions and types actually emitted by the
extension. The example grants the researcher SELECT on `public.employees`, the
writer SELECT/INSERT/UPDATE on `public.reports`, and Alice SELECT on employees
through User policies. Both agents are forbidden from payroll; the researcher
cannot modify tables or access reports, and the writer cannot access employees.
Replace these examples with your own provisioned entities and
policies. The library does not automatically load or modify them.

```python
import os
from abac import ABAC, PostgresConfig

abac = ABAC(
    identity_mode="scoped",
    postgres=PostgresConfig(
        database="postgres",
        socket_dir="/var/run/postgresql",
        identity_socket_path="/run/abac-db/identity.sock",
        postgres_uid=int(os.environ["ABAC_POSTGRES_UID"]),
    ),
)
abac.run("main:run_database", application_root="/path/to/application")
```

This host-side example assumes you implement `run_database` in your application's
`main.py` and wrap each agent invocation with its own security context.
The launcher exposes only `main.py`, `tools.py`, `mcp_client.py`, `abac/`, and
`config/` under `/app`; arbitrary application modules are not included. You can
also pass the same `postgres` configuration to `WorkspaceRuntime`. Scoped mode
requires authenticated Cedar Unix transport and enables proxy networking.
Inside the managed invocation, `psql` and `psycopg.connect()` use the provided
environment. Install the optional driver dependencies with
`python -m pip install -e '.[postgres]'`. SQLAlchemy/LangChain can use
`postgresql+psycopg://agent@/postgres` with PGHOST pointing at the provided socket.

Finish database work before returning from an invocation. Close connections and
dispose pools there; do not retain them across agents. Client disconnection does
not prove a server-side query has stopped. Detached jobs, outstanding server work
at handoff and server-side termination are outside this lifecycle guarantee.
The snapshot's invocation ID and generation do not bind a database session or
running query to that invocation; the fallback reads the active identity at
check time.

## Cache and enforcement limits

The existing cluster-shared cache is unchanged: keys contain role, object,
subobject and action, **not agent identity or invocation**. Default TTL is
300 seconds; `pg_authorization.cache_ttl` permits 1–86,400 seconds. Changing TTL
affects newly stored entries, not expiry timestamps of existing entries. Shorter
TTL reduces stale-decision duration and increases PDP traffic for ordinary users
too. `cache_enabled = off` disables caching globally. Scope switches do not reset
it. Explicit reset functions and existing PDP invalidation behavior remain.
This cache is independent of the manager's FUSE cache: `ABAC_CACHE_TTL=0` and
`abac.engine.invalidate_cache()` do not disable or invalidate database entries.

Both Allow and Deny can cross active agent identities until expiry. Cached allows
can survive PDP outages. An active identity is still required on each fallback,
but expiry is **not** identity isolation. Agent transport, credential, malformed
response and evaluation errors deny without being inserted into the cache.
Fresh agent responses require exact Allow/Deny and empty diagnostics.errors;
legacy users keep their existing IGNORE/substring handling.

Existing gaps intentionally remain:

| Situation | Result |
| --- | --- |
| Native GRANT, PUBLIC privilege, ownership or superuser permission suffices | Core can skip the fallback; Cedar Deny cannot veto it. |
| A table permission is satisfied | Independent column checks can be skipped, including a column forbid. Default NULL column ACLs also have a pre-hook return. |
| Owner-executed views or SECURITY DEFINER functions | Native/owner/superuser paths may skip checks; there is no complete dependency enforcement. |
| Utility commands, DDL and function execution | Existing hooks do not provide universal preauthorization. PostgreSQL handles unsupported operations through existing native rules. |
| System/catalog metadata, constants, or other operations lacking these ACL hooks | No claim that Cedar is consulted. |
| Another authorization hook grants before this plugin | Existing hook-chain behavior can bypass Cedar. |
| Multiple databases/runtimes share this role/cache/PDP | Identity, local OID and resource-name collisions are unsupported. |
| Catalog sync, rename or rolled-back DDL | Existing empty metadata, create-if-present update limitation, and nontransactional external sync remain. |

There is no row-level ABAC or column masking. Same-host administrative access,
policy edits, and previously returned/buffered data are outside the boundary.

## Interactive library example

Run the interactive example from the repository root:

```sh
# Set GEMINI_API_KEY.
export ABAC_TEST_POSTGRES_BIN=/your/patched-postgres/bin
# Optional if Cedar-Agent is built under cedar-agent/target/{debug,release}.
export ABAC_TEST_CEDAR_BINARY=/your/cedar-agent
.venv/bin/python experiments/library_example/main.py
```

The local fixture starts isolated Cedar-Agent and PostgreSQL services,
loads combined filesystem/network/database policies, and seeds temporary data.
It disables PostgreSQL's authorization cache and entity sync. The launcher
supplies `PostgresConfig` to `ABAC.run()`; `main.py` launches its interactive coroutine inside the managed
scoped runtime. See [the example README](../experiments/library_example/README.md)
for prerequisites, identities, and cleanup behavior.

The agent receives `sql_db_query`. Each tool call opens and closes its own
connection, runs SQL unchanged, limits displayed results to 100 rows, and commits
successful writes. Queries remain subject to the active agent's database policies
and the enforcement limitations described above.

## Verification

Run the [deterministic authorization demo](https://github.com/tridentfsnetdb-max/experiments/tree/main/authorization_demo) to check database authorization with patched PostgreSQL and Cedar-Agent. Run `cargo test` from the `cedar-agent` checkout to check the policy service.
