# Cedar ABAC for agent workspaces

`abac` is Trident's Python runtime for attribute-based access control. It uses
Cedar-Agent to check configured LangChain tool arguments, workspace filesystem
operations, and outbound TCP connections through its network proxy. It also
supports an optional PostgreSQL integration.

Use `ABAC.run()` to launch an application in a managed workspace. The runtime
can use one fixed agent identity or switch identities as agents take turns in
one process. Scoped execution relies on trusted Python orchestration.

## Getting started

Use Python 3.10 or newer.

Managed execution requires Linux, Bubblewrap, libfuse, access to `/dev/fuse`,
and working namespaces. Configure a running [Cedar-Agent](https://github.com/tridentfsnetdb-max/cedar-agent)
with your schema, entities, and policies. Scoped execution and network proxying
require its authenticated Unix socket.

For a runnable LangChain application, see the [library example](https://github.com/tridentfsnetdb-max/experiments/tree/main/library_example).
