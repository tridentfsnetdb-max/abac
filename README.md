# Cedar ABAC for agent workspaces

`abac` applies Cedar authorization to LangChain tools, filesystem operations,
and outbound TCP connections. It supports a fixed identity for one agent or
scoped identities for several agents sharing one managed Python process.
Cedar Agent is the policy decision point (PDP); this package supplies the
enforcement points and invocation lifecycle.

The package queries a running PDP. It does not load local schemas, entities,
or policies automatically. Read [SECURITY.md](../SECURITY.md) for the security
boundary and accepted gaps, and [PostgreSQL integration](POSTGRES.md) for the
optional database fallback.

## Contents

- [How enforcement works](#how-enforcement-works)
- [Setup and first run](#setup-and-first-run)
- [Attach ABAC to an agent](#attach-abac-to-an-agent)
- [Scoped identities and background work](#scoped-identities-and-background-work)
- [Filesystem authorization](#filesystem-authorization)
- [Network authorization](#network-authorization)
- [Configuration](#configuration)
- [MCP and PostgreSQL](#mcp-and-postgresql)
- [API and module map](#api-and-module-map)
- [Verification and troubleshooting](#verification-and-troubleshooting)
- [Current limitations](#current-limitations)

## How enforcement works

| Layer | What it does | When to use it |
| --- | --- | --- |
| Tool middleware | Checks declared workspace path arguments before calling a tool; redirects standalone shell tools into a sandbox. | Standard filesystem tools and custom tools with explicit path arguments. |
| Managed filesystem | Bubblewrap exposes a FUSE-backed workspace at `/workspace`; FUSE checks reads and mutations against Cedar. | Shells, scripts, opaque tools, and complete agent pipelines. |
| Network proxy | An isolated network namespace routes TCP connections through a host-side Cedar proxy. | Per-agent destination permissions; required for scoped execution. |
| Identity controller | Pins identity, context, and generation to operations and coordinates invocation handoffs. | Several agents with different permissions in one managed process. |

In a managed runtime, middleware and FUSE protect the same workspace. Standard
tools use `/workspace`; shell tools run in the existing namespace. External
mounts also pass through FUSE instead of being bound directly into the sandbox.
Selected system/application code is exposed read-only; private temporary files
are outside workspace ABAC.

Fresh filesystem and network checks deny on transport failures, invalid
decisions, or reported policy evaluation errors, including `Allow` responses
with errors. FUSE can reuse a cached allow until its TTL expires. Orchestration,
tool implementations, and policy administrators remain trusted.

## Setup and first run

Run commands from the workspace root unless stated otherwise.

### 1. Install dependencies

Use Python 3.10 or newer and the project's virtual environment when available:

```bash
python -m pip install -e .
```

If creating an environment, place it at `.venv/` or `venv/` under the application
root so the managed runtime can expose it at `/opt/venv`.

Managed execution additionally needs Linux, Bubblewrap (`bwrap`), libfuse,
fusepy, accessible `/dev/fuse`, and working user/mount namespaces. Proxy mode
also requires network namespace support. Missing sandbox prerequisites fail
execution; commands do not fall back to unprotected host execution.

### 2. Start Cedar Agent

Build the local policy service:

```bash
cargo build --manifest-path cedar-agent/Cargo.toml
```

Configure a local token and Unix transport in each application terminal. Replace
the example token with your own value, and use the same value for the server:

```bash
export CEDAR_AGENT_AUTHENTICATION='replace-with-your-local-token'
export CEDAR_AGENT_TRANSPORT=unix
export CEDAR_AGENT_SOCKET=/tmp/abac-cedar.sock
export CEDAR_AGENT_REQUIRE_AUTH=true
```

Start Cedar with this workspace's example schema, entities, and policies:

```bash
cedar-agent/target/debug/cedar-agent \
  --addr 127.0.0.1 --port 8180 \
  --schema cedar-agent/abac_schema.json \
  --data cedar-agent/abac_data.json \
  --policies cedar-agent/abac_policies.json \
  --unix-socket "$CEDAR_AGENT_SOCKET"
```

The server reads `CEDAR_AGENT_AUTHENTICATION` from its environment. The client
sends that value verbatim; it does not add `Bearer`. Unix transport requires
authentication and uses length-prefixed JSON over an authorization-only socket.
See the [Cedar Agent README](../cedar-agent/README.md) for service configuration.

HTTP remains the client default at `http://localhost:8180/v1`. It is sufficient
for direct checks and fixed execution with shared networking. Managed proxy
and scoped modes require Unix transport because the child has no external
network route to an HTTP PDP.

### 3. Run a demo

In another terminal, with the same Cedar environment and either
`GEMINI_API_KEY` or `OPENAI_API_KEY` set:

```bash
mkdir -p output
python main.py --collaborate
```

Collaboration mode automatically uses scoped execution. A persistent writer
delegates separate questions to a stateless researcher, then writes
`output/collaboration_report.md`.

| Demo identity | Filesystem policy | Network policy |
| --- | --- | --- |
| `agent_report_writer` | Write under `output/`, including the report; workspace reads explicitly forbidden. | OpenAI and Gemini HTTPS endpoints. |
| `agent_research_analyst` | Read `data/` and its registered descendants; writes explicitly forbidden. | Model endpoints plus the configured Google and Wikipedia domains over HTTPS. |

The writer's directory permit also covers other `output/` descendants through
path inheritance. The researcher receives only the current delegated question;
its checkpointing is disabled, including inherited writer checkpoints. The
writer keeps its conversation in process memory and has delegation, write, and
managed bash tools.

Override IDs with `ABAC_COLLAB_WRITER_ID` and `ABAC_COLLAB_RESEARCHER_ID`; custom
IDs need matching Cedar entities with the `report_writer` or `research_analyst`
role. Additional research files need matching resource entities under
`Resource::"data"` for the shipped hierarchy-based policy. Other destination
domains need additional network policies.

The interactive single-agent demo uses proxy networking too:

```bash
python main.py --interactive
python main.py --interactive --scoped
```

The first uses fixed identity `agent_qa`; the second adds invocation scoping.
Optional MCP setup is described [below](#mcp-and-postgresql).

## Attach ABAC to an agent

For standard filesystem tools, set their workspace roots and attach middleware:

```python
from abac import ABAC
from langchain.agents import create_agent
from langchain_community.tools.file_management import ReadFileTool, WriteFileTool
from langchain_openai import ChatOpenAI

abac = ABAC(workspace_root="/path/to/workspace")
security = abac.for_agent("agent_qa", {"time": "morning"})
agent = create_agent(
    ChatOpenAI(model="gpt-4o-mini", temperature=0),
    tools=security.protect_tools([ReadFileTool(), WriteFileTool()]),
    middleware=[security.middleware()],
)
result = agent.invoke({"messages": [("user", "Write a summary in output/report.md")]})
```

The workspace, agent entity, model credentials, and permissions must already
exist. Context keys must match the Cedar action schema: the shipped filesystem
schema supports caller fields `time` and `ip` and automatic `now`. Put role and
department facts in principal entities unless the schema declares them as
context fields.

### Caller context and environment time

`context_attrs` is an optional facility for additional caller-defined fields.
Declare their names and types in each relevant Cedar action schema before using
them in policies. Existing `time` and `ip` fields are supplied values; they do
not establish the actual clock time or network origin. Approval, MFA and other
authorization facts must come from trusted orchestration or authentication.

`now` is reserved: public APIs reject caller-supplied `now`, even when automatic
collection is disabled. By default, the enforcement process collects UTC time
with millisecond precision and sends it as a Cedar `datetime`, for example
`{"now": {"__extn": {"fn": "datetime", "arg": "2026-10-29T09:00:00.000Z"}}}`.
Filesystem/application checks and network resolve/connect decisions receive
this field. PostgreSQL context is unchanged.
For a custom PDP schema, declare optional `now` with type `Extension` and name
`datetime` in each relevant action context before using it in policies.

For example, after adding this policy to the PDP, writes to `output` expire at
the specified UTC instant:

```cedar
forbid (principal, action == Action::"write", resource == Resource::"output")
when {
    !(context has now && context.now < datetime("2026-12-31T00:00:00Z"))
};
```

Existing permits are still required. Fresh collection happens for each uncached
authorization operation, not once per invocation. One filesystem check shares
its timestamp across ancestor and symlink-target evaluations. A FUSE cache hit
does not collect time or contact Cedar, so cached decisions can outlive a time
restriction until TTL expiry or explicit invalidation. Use `cache_ttl=0` for a
fresh decision on every check.

Disable collection with `ABAC(environment_time=False)` or
`ABAC_ENVIRONMENT_TIME=false`. An explicit setting overrides the environment;
the resolved setting is propagated to managed children and network proxies.
Collection failures deny access and are not cached. The host clock is trusted;
existing network tunnels are not terminated when a time restriction changes.

`protect_tools()` adjusts standard file-tool roots; attach middleware as well
to authorize tool calls. Standard file checks remain mandatory even when their
registry entries are absent. Missing or invalid required path arguments deny
execution; listing/searching with an omitted directory checks `.`. Copy requires
source read and destination write; move also requires source write.

Custom host tools must faithfully use the resources declared by their checks.
Tools without checks, or marked `abac_opaque_host_io`, require managed execution.
Use the managed runtime for arbitrary shell, interpreter, or opaque filesystem
I/O. Root adjustment alone does not materialize external virtual mounts on the
host.

For an application-level permission check:

```python
error = security.authorize("read", "data/students.csv")
if error is not None:
    raise PermissionError(error)
```

This returns `None` on allow and an error string on deny. Authorization and
subsequent host I/O are separate operations; this check does not eliminate
filesystem races.

## Scoped identities and background work

Use scoped mode when agents in one managed process need different permissions.
Only one identity is active at a time: overlapping invocations queue, and
nested delegation suspends the parent before activating the child. Parent
execution resumes with a fresh generation after child cleanup. Protected I/O
is denied between invocations; connection closure and operation draining
precede identity activation acknowledgements.

Wrap each agent with its own security context. For example, this entrypoint can
live in the managed bundle's `main.py`:

```python
from abac import ABAC
from langchain.agents import create_agent
from langchain_community.tools.file_management import ReadFileTool
from langchain_openai import ChatOpenAI

async def run_scoped():
    abac = ABAC(
        workspace_root="/workspace",
        identity_mode="scoped",
        cleanup_timeout=30,
        cancellation_timeout=5,
    )
    security = abac.for_agent("agent_summarizer", {"time": "morning"})
    agent = security.wrap_agent(create_agent(
        ChatOpenAI(model="gpt-4o-mini", temperature=0),
        tools=security.protect_tools([ReadFileTool()]),
        middleware=[security.middleware()],
    ))
    return await agent.ainvoke({
        "messages": [("user", "Summarize data/students.csv")],
    })
```

Launch it from the application root with the authenticated Cedar environment:

```bash
abac-run --identity-mode scoped main:run_scoped
```

`abac-run` accepts `module:callable` followed by positional string arguments;
entrypoints may be synchronous or asynchronous. Integer results become exit
codes; other results produce exit code zero. The CLI's fixed-mode identity
defaults to `pipeline`, which needs its own permissions. Programmatic
`ABAC.run()` also accepts `agent_id`, `context_attrs`, `application_root`, and
`identity_mode`.

The launcher exposes only `main.py`, `tools.py`, `mcp_client.py`, `abac/`, and
`config/` from the application root under `/app`. Arbitrary application modules
are not automatically included. It selects `/opt/venv/bin/python` when a local
`.venv` or `venv` exists, otherwise `/usr/bin/python3`. For direct commands,
use `WorkspaceRuntime.run(command_list, application_root=...)` and choose an
interpreter path available inside the namespace.

Scoped execution automatically enables proxy networking; explicitly passing
`network_proxy=False` is rejected. Wrapping an agent alone does not launch the
Bubblewrap/FUSE runtime.

### Own work that can outlive its caller

Inside a wrapped invocation, use the active context's helpers:

```python
async def finish_report():
    await security.run_in_thread(write_report, report)

security.spawn(finish_report())
completed = await security.run_process(["sh", "-c", "cat data/students.csv"])
```

Here `security`, `write_report`, and `report` belong to the enclosing application.
The wrapper waits for owned tasks and managed descendants before handoff.
`run_in_thread()` retains ownership until the actual thread exits even if its
awaiter is cancelled. Cooperative thread code can poll
`security.cancellation_event`. `run_process()` captures stdout/stderr, returns
`subprocess.CompletedProcess`, and supervises a process group; commands must
not detach into another session. Synchronous protected tools use tracked
fallback threads when invoked asynchronously. Async tool internals must use
managed helpers for background work too.

After `cleanup_timeout` (default 30 seconds), cleanup cancels tasks, signals the
thread cancellation event, and sends SIGTERM to managed process groups. It
allows `cancellation_timeout` (default 5 seconds) for completion. A deadline
raises `CleanupError` even when cancellation succeeds; later calls may run once
cleanup is confirmed. Unfinished work revokes protected access and blocks
further execution until restart. Python threads are never forcibly terminated,
and owned background exceptions are reported.

Use `ainvoke()` or `astream()` inside an event loop. Synchronous `invoke()` on
the event-loop thread is rejected. Consume streams fully or close them when
stopping early:

```python
from contextlib import aclosing

async with aclosing(agent.astream(inputs)) as stream:
    async for update in stream:
        if enough_information(update):
            break
```

Unconsumed streams retain invocation ownership. Raw tasks, threads, executor
work, detached processes, and calls to unwrapped runnables are outside the
lifecycle guarantee. Keep buffered files, live connections, and background
jobs within their invocation. Scoping does not isolate Python memory or revoke
data already read.

## Filesystem authorization

Use workspace-relative resources such as `data/students.csv`; `.` represents
the root. The path enforcer normalizes relative paths and rejects null bytes,
absolute host paths, `..` escapes, and symlink targets outside the selected
workspace or mount source.

For each action, authorization checks the requested path, its ancestors, and
`.`. For `data/students.csv`, that means `data/students.csv`, `data`, then `.`:

- A permit anywhere in the chain grants that action unless another check
  explicitly forbids it or reports an evaluation error.
- An ordinary no-match denial on a parent does not block a permitted child.
- Read and write are independent. A folder permit covers descendants,
  including new paths without resource entities; a permit on `.` covers the
  whole workspace.
- An internal symlink requires authorization of both its logical path and its
  resolved target, including both ancestor chains.

For example, a write permit on `output` covers `output/new-report.txt`, while a
write forbid on that file or on `output` still blocks it. Policies using Cedar
entity membership or attributes additionally need the appropriate entities.

FUSE uses `read` for file reads and directory listings, and `write` for
creation, content changes, deletion, and metadata mutations. Rename checks
both old and new paths. Directory listings expose all names after the directory
is authorized; `getattr` exposes metadata without a Cedar decision.

### Decision caching

Only FUSE filesystem checks use the decision cache. `ABACManager` owns one
shared TTL/LRU cache for its enforcers. It stores complete path outcomes,
including ancestor and symlink-target checks. Direct tools, application checks,
and network authorization query the PDP each time.

The key and evaluation share an identity/caller-context/path snapshot, including the
workspace, mounts, resolved target, invocation ID, and generation. The default
TTL is 2 seconds and the size limit is 4096 entries. Allows, explicit forbids,
and ordinary no-match denials can be cached. Invalid paths/contexts, transport
failures, invalid decisions, and reported evaluation errors are not cached.
Caller-supplied context remains in the key; generated `now` is excluded. Time
is collected only after a cache miss, and cached allows or denials can remain
effective across a time restriction until expiry or invalidation.

Policy and entity changes do not automatically invalidate entries. Cached
allows can survive PDP outages until expiry. Use `abac.engine.invalidate_cache()`
to clear the manager's cache, or set `ABAC_CACHE_TTL=0` / `ABAC(cache_ttl=0)` for
fresh decisions on every check. Explicit application settings override the
environment. Snapshot consistency protects cache correctness; it does not bind
later I/O to the authorized filesystem object.

## Network authorization

Fixed execution shares host networking by default. Set `ABAC_NETWORK_MODE=proxy`
or pass `network_proxy=True` to `ABAC` or `WorkspaceRuntime` for enforced egress.
Scoped mode enables it automatically.

In proxy mode, Bubblewrap creates a network namespace with no external network
interface. A loopback bridge accepts HTTP proxy/CONNECT and SOCKS5 TCP traffic
and forwards requests through a private Unix socket to the host-side proxy.
The runtime sets upper/lower-case HTTP, HTTPS, and ALL proxy variables and
clears `NO_PROXY`. Clients must support these proxy protocols.

For each new connection to `Resource::"network-egress"`:

1. Domain destinations require `resolve` permission before proxy-side DNS.
2. Each candidate IPv4/IPv6 address requires `connect` permission before dialing.
3. Direct IP destinations skip `resolve` and still require `connect`.

Resolve context contains `domain` and `direction="egress"`. Connect context
contains `destination_port`, `protocol="tcp"`, `direction="egress"`, the Cedar
IP extension value `destination_ip`, and `domain` when supplied. General
filesystem context attributes are not forwarded into network requests. The
manager adds fresh automatic `now` separately for each resolve/connect decision.

Decisions are not cached. Policy changes affect new connections; existing
tunnels remain open. Scoped identity handoff closes outgoing connections.
UDP, QUIC, ICMP, and raw packet access have no supported proxy route. Domain
permits alone can allow private resolved IPs; add subnet conditions or explicit
forbids when destination IP restrictions are required.

## Configuration

`ABAC` defaults the workspace root and config paths to the current working
directory. Pass `workspace_root`, `registry_path`, and `mounts_path` explicitly
when launching elsewhere. Agent IDs must be non-empty application-controlled
strings. `for_agent()` copies caller context into a read-only mapping; nested
values are copied but are not deeply frozen. Reserved keys are also checked
at authorization time. Callers must not supply `now`.

### Environment variables

| Variable | Purpose | Default |
| --- | --- | --- |
| `CEDAR_AGENT_URL` | HTTP PDP base URL. | `http://localhost:8180/v1` |
| `CEDAR_AGENT_TRANSPORT` | `http` or `unix`. | `http` |
| `CEDAR_AGENT_SOCKET` | Unix PDP socket; required for Unix transport. | Unset |
| `CEDAR_AGENT_AUTHENTICATION` | Token sent verbatim in authorization requests. | Unset |
| `CEDAR_AGENT_TIMEOUT` | Positive request timeout in seconds. | `2.0` |
| `CEDAR_AGENT_REQUIRE_AUTH` | Require a token: `1`, `true`, `yes`, or `on`. Unix always requires one. | `false` |
| `ABAC_CACHE_TTL` | FUSE decision TTL in seconds; non-positive disables caching. | `2.0` |
| `CEDAR_AGENT_CACHE_TTL` | Fallback when `ABAC_CACHE_TTL` is empty/unset. | `2.0` |
| `ABAC_CACHE_MAX_SIZE` | Maximum FUSE cache entries. | `4096` |
| `ABAC_ENVIRONMENT_TIME` | Collect automatic UTC `now`; accepts `true`/`false`, `1`/`0`, `yes`/`no`, `on`/`off`. | `true` |
| `ABAC_NETWORK_MODE` | Fixed managed networking: `shared` or `proxy`. | `shared` |
| `ABAC_MCP_URL` | Interactive demo's MCP endpoint. | `http://localhost:8765/mcp` |
| `ABAC_COLLAB_WRITER_ID` | Collaboration writer identity. | `agent_report_writer` |
| `ABAC_COLLAB_RESEARCHER_ID` | Collaboration researcher identity. | `agent_research_analyst` |
| `ABAC_TEST_CEDAR_BINARY` | Explicit local Cedar binary for integration tests. | Auto-discovered |
| `ABAC_TEST_POSTGRES_BIN` | Installed patched PostgreSQL `bin` directory required by the full-stack test suite. | Required for tests |

The runtime injects `ABAC_WORKSPACE_RUNTIME=1`,
`ABAC_VIRTUAL_WORKSPACE=/workspace`, and its identity/network mode. Control
credentials and those markers are runtime plumbing; application environment
settings alone do not establish an enforcement boundary.

### Tool registry

[config/tool_registry.json](../config/tool_registry.json) declares path checks
and standalone sandbox settings. For example:

```json
{
  "read_file": {
    "checks": [{"action": "read", "resource_arg": "file_path"}]
  },
  "bash": {
    "sandbox": {
      "enabled": true,
      "shell": "bash",
      "command_arg": "command",
      "unshare_net": true,
      "timeout": 30
    }
  }
}
```

Registry resource checks use workspace path authorization, even for arguments
named `url` or `query`; they do not authorize network destinations. Use proxy
mode for that. Standard filesystem checks cannot be removed by omitting their
entries. Built-in shell names still select a sandbox with object-form settings;
do not use boolean `sandbox: false`, which bypasses that selection and can reach
a host handler if argument checks permit it.

`SandboxExecutor.execute()` defaults to isolated networking (`unshare_net=True`)
for a single command. Disabling it shares host networking; the dynamic egress
proxy belongs to `WorkspaceRuntime`. Completed results contain `returncode`,
`stdout`, `stderr`, and `denied_paths`; startup failures include `error` and may
omit `denied_paths`.

### External mounts

[config/mounts.json](../config/mounts.json) contains virtual workspace mounts:

```json
[
  {"source": "/srv/shared-inputs", "target": "inputs"}
]
```

Sources must exist. Targets must be new, non-root relative paths with existing
directory parents; duplicate and overlapping targets are rejected. Relative
sources in JSON resolve against the config file's directory. Add Cedar
resources and policies for the virtual target paths. The shipped configuration
maps the application root (`..` relative to `config/`) at `try2`; review that
source before using a different workspace.
Missing registry/mount files produce `{}` / `[]`; malformed JSON raises an error.

## MCP and PostgreSQL

### Independent MCP server

The interactive demo can discover tools from a separate streamable-HTTP server:

```bash
python mcp_server.py
# In another terminal with the Cedar environment and a model key:
python main.py --interactive
```

The bundled server binds to `127.0.0.1:8765` and optionally serves
`get_policy_subjects` when `policy/subjects.json` exists. The client prefixes
discovered tool names with the server name. Change the endpoint using
`ABAC_MCP_URL` and update Cedar network permissions to match.

The server owns its filesystem access; local middleware does not enforce
remote server I/O. The bundled server has no application authentication.
Remote services need their own authorization boundary.

### PostgreSQL ACL fallback

See [POSTGRES.md](POSTGRES.md) for provisioning, credentials, policies, and
complete limitations. This requires the patched `postgres-cedar-auth` source
fork, a configured shared `agent` login, and one local sequential runtime.

After following that setup, install optional drivers and run either demo:

```bash
python -m pip install -e '.[postgres]'
python main.py --collaborate --database-check
python main.py --collaborate --database
```

The check needs no model API key and compares real SQL permissions for both
agents; the interactive variant gives each agent a query tool. This is an ACL
fallback, not mandatory authorization of every SQL operation. Native grants,
ownership, views/functions, and uncovered commands can bypass Cedar. The
separate database cache can reuse decisions across agents until expiry; the
FUSE cache settings above do not control it. Close connections and finish
database work within its invocation; server-side termination at handoff is
outside the guarantee.

## API and module map

| Module | Main APIs and responsibility |
| --- | --- |
| [integration.py](integration.py) | `ABAC`, `AgentSecurityContext`, `ABACMiddleware`, `SandboxExecutor`, `WorkspaceRuntime`, `ManagedPipelineRunner`, `enforce_abac`; tool checks and managed launch. |
| [manager.py](manager.py) | `ABACManager`, `CedarAgentConfig`, `AuthorizationResult`, `CedarAgentError`; HTTP/Unix PDP client and shared FUSE decision cache. |
| [filesystem.py](filesystem.py) | `WorkspacePathEnforcer`, `WorkspaceMount`, `ResolvedPath`; path resolution, mount validation, ancestor/target authorization. |
| [fuse.py](fuse.py) | `CedarFUSEPEP`, `unmount_fuse`; syscall callbacks and mount cleanup. |
| [identity.py](identity.py) | `IdentityController`, `IdentityError`; pinned snapshots, generation fencing, control sessions, revocation. |
| [scoped.py](scoped.py) | `ScopedAgent`, `CleanupError`; invocation ownership, delegation, streaming, managed work. |
| [network.py](network.py) | `ABACNetworkProxy`, `NetworkRequest`, `ProxyBridge`, `NetworkProxyError`; TCP egress authorization and namespace bridge. |
| [cache.py](cache.py) | `DecisionCache`; thread-safe TTL/LRU storage and invalidation. |
| [postgres.py](postgres.py) | `PostgresConfig`; managed local PostgreSQL configuration. |
| [__init__.py](__init__.py) | Public package exports; network classes load lazily. |

`ABACManager.authorize(subject_id, resource_id, action, context_attrs=None)`
returns `AuthorizationResult(decision, reasons, errors)`. A filesystem request
looks like:

```json
{
  "principal": "Agent::\"agent_summarizer\"",
  "action": "Action::\"read\"",
  "resource": "Resource::\"data/students.csv\"",
  "context": {"time": "morning"}
}
```

HTTP posts this to `/v1/is_authorized`. Unix requests carry the same payload
with authorization in a JSON frame prefixed by a four-byte big-endian length.
The client preserves reported diagnostics; malformed diagnostic fields are
treated as empty. `ABACManager.evaluate()` checks only `decision == "Allow"`
and does not reject accompanying errors. Use the enforcement APIs for
protected I/O. `health_check()` verifies responsiveness, not permissions.

Middleware/application audit events are available through `ABAC.audit_events`
when enabled. FUSE and lifecycle records use `abac_audit`; network records use
`abac_network`. The event tuple is not a complete I/O audit trail. Tokens must
not appear in errors or audit records.

## Verification and troubleshooting

Run the [deterministic authorization demo](https://github.com/tridentfsnetdb-max/experiments/tree/main/authorization_demo) to check filesystem, network, and database enforcement. PostgreSQL build prerequisites are in [POSTGRES.md](POSTGRES.md).

| Symptom | Check |
| --- | --- |
| Proxy/scoped startup rejects HTTP transport | Configure authenticated Unix transport and start Cedar with the matching socket. |
| FUSE or namespace startup fails | Check `bwrap`, libfuse, `/dev/fuse`, and host namespace permissions. |
| Managed entrypoint cannot import | Confirm the module is in the exposed application bundle and dependencies are installed in its `.venv`/`venv` or system interpreter. |
| A new file is denied | Check parent write permissions, explicit forbids, and resource entities required by attribute/hierarchy policies. |
| An entity/policy update seems ineffective | Expire or invalidate the FUSE cache; PostgreSQL uses a separate cache. |
| Later invocations stop after cleanup failure | Inspect unfinished job labels; blocked runtimes require restart. Use owned-work helpers and close streams. |

## Current limitations

- Path authorization and backing-filesystem I/O are separate. Concurrent
  symlink or parent-directory replacement can bypass target authorization and
  containment. A second realpath check or final-component `O_NOFOLLOW` does
  not fix parent races; descriptor-relative handling is still needed.
- Directory rename can move forbidden children without checking them.
  Authorized directory listings reveal all names, and `getattr` reveals
  metadata without Cedar authorization.
- Cached FUSE allows can survive PDP outages or policy/entity changes until
  expiry. Fresh decisions do not resolve filesystem races.
- Scoped execution is cooperative within trusted Python orchestration. It
  does not isolate shared memory, revoke previously read data, or adopt raw
  background work automatically. The control listener closes after the first
  successful authentication; that connection serves subsequent invocations
  and handoffs. Losing the authenticated control session
  revokes access and blocks the runtime.
- Scoped mounts use direct I/O and zero entry/attribute cache timeouts;
  workspace memory mapping is unsupported. Root metadata and descriptor
  release remain available while inactive for readiness and cleanup.
- Fixed shared networking has no per-connection Cedar enforcement. In proxy
  mode, policy revocation affects new connections; existing tunnels persist
  until closed or a scoped identity handoff occurs.

See [SECURITY.md](../SECURITY.md) for deployment guidance and the complete
boundary description.
