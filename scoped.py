"""Sequential Runnable execution and explicitly owned background work (Python 3.10+)."""

from __future__ import annotations

import asyncio
import contextvars
import inspect
import math
import os
import signal
import subprocess
import threading
import time
import uuid
from contextlib import asynccontextmanager, contextmanager

from langchain_core.runnables import Runnable
from langchain_core.tools import BaseTool, StructuredTool

from .identity import IdentityClient, IdentityError
from .context import caller_context

_scope = contextvars.ContextVar("abac_invocation", default=None)
_job = contextvars.ContextVar("abac_owned_job", default=None)
_coordinators = {}
_coordinators_lock = threading.Lock()


class CleanupError(IdentityError):
    """Cleanup reached a deadline, or owned work failed."""


def positive_timeout(value, name):
    value = float(value)
    if not math.isfinite(value) or value <= 0:
        raise ValueError(f"{name} must be finite and positive")
    return value


async def _finish_despite_cancellation(awaitable):
    """Complete a transition/cleanup before delivering caller cancellation."""
    task = asyncio.ensure_future(awaitable)
    cancelled = False
    while True:
        try:
            result = await asyncio.shield(task)
            return result, cancelled
        except asyncio.CancelledError:
            if task.done():
                return task.result(), True
            cancelled = True


class Work:
    def __init__(self, label, cancel=None):
        self.label = label
        self.cancel = cancel or (lambda: None)
        self.done = threading.Event()
        self.error = None
        self.result = None
        self.handoffs = 0
        self.parent = _job.get()
        self.owner = None
        self.observed = False


class Invocation:
    def __init__(self, security, coordinator, parent):
        self.security = security
        self.coordinator = coordinator
        self.parent = parent
        self.id = uuid.uuid4().hex
        self.context = caller_context(security.context_attrs)
        self.jobs = []
        self.lock = threading.Lock()
        self.children = threading.Lock()
        self.tools = threading.Lock()
        self.cancel_event = threading.Event()
        self.alive = True
        self.cancelling = False
        self.suspending = False

    def add(self, job):
        with self.lock:
            if not self.alive or self.cancelling:
                raise IdentityError("invocation is closed or cancelling; new work is denied")
            job.owner = self
            self.jobs.append(job)

    def admit_tool(self, job):
        with self.lock:
            if not self.alive or self.cancelling:
                raise IdentityError("invocation is closed or cancelling")
            if self.suspending or self.coordinator.active is not self:
                return False
            job.owner = self
            self.jobs.append(job)
            return True

    def pending(self, exclude_handoffs=False):
        with self.lock:
            return [work for work in self.jobs if not work.done.is_set()
                    and not (exclude_handoffs and work.handoffs)]

    def errors(self):
        with self.lock:
            errors = [work.error for work in self.jobs if work.done.is_set() and work.error
                      and not work.observed and not isinstance(work.error, asyncio.CancelledError)]
            self.jobs = [work for work in self.jobs if not work.done.is_set()]
        return errors

    def cancel(self):
        self.cancelling = True
        self.cancel_event.set()
        for work in self.pending():
            try:
                work.cancel()
            except Exception as exc:
                # A failed cancellation request is not evidence of completion.
                self.coordinator.audit("cancellation_failed", invocation_id=self.id,
                                       job=work.label, error=str(exc))

    def cleanup_error(self, expired, exclude_handoffs=False):
        pending = self.pending(exclude_handoffs)
        if pending:
            reason = "unfinished owned work: " + ", ".join(work.label for work in pending)
            self.coordinator.block(reason)
            raise CleanupError(reason + "; runtime blocked until restart")
        errors = self.errors()
        if expired:
            raise CleanupError("background cleanup deadline expired; cancellation completed")
        if errors:
            raise CleanupError("owned background work failed: " + "; ".join(str(e) for e in errors)) from errors[0]

    def drain(self, exclude_handoffs=False):
        deadline = time.monotonic() + self.security.abac.cleanup_timeout
        while self.pending(exclude_handoffs) and time.monotonic() < deadline:
            time.sleep(0.005)
        expired = bool(self.pending(exclude_handoffs))
        if expired:
            self.coordinator.audit("cleanup_deadline", invocation_id=self.id)
            self.cancel()
            deadline = time.monotonic() + self.security.abac.cancellation_timeout
            while self.pending(exclude_handoffs) and time.monotonic() < deadline:
                time.sleep(0.005)
        self.cleanup_error(expired, exclude_handoffs)

    async def adrain(self, exclude_handoffs=False):
        deadline = time.monotonic() + self.security.abac.cleanup_timeout
        while self.pending(exclude_handoffs) and time.monotonic() < deadline:
            await asyncio.sleep(0.005)
        expired = bool(self.pending(exclude_handoffs))
        if expired:
            await asyncio.to_thread(self.coordinator.audit, "cleanup_deadline", invocation_id=self.id)
            await asyncio.to_thread(self.cancel)
            deadline = time.monotonic() + self.security.abac.cancellation_timeout
            while self.pending(exclude_handoffs) and time.monotonic() < deadline:
                await asyncio.sleep(0.005)
        # A blocked transition closes external sockets; do not block the event loop.
        await asyncio.to_thread(self.cleanup_error, expired, exclude_handoffs)


class Coordinator:
    def __init__(self, client):
        self.client = client
        self.gate = threading.Lock()
        self.active = None
        self.blocked = None

    def check(self):
        if self.blocked:
            raise IdentityError(f"runtime blocked until restart: {self.blocked}")

    def audit(self, event, **details):
        try:
            self.client.request("audit", event=event, details=details)
        except BaseException as exc:
            self.block(str(exc))
            raise

    def block(self, reason):
        self.blocked = str(reason)
        self.active = None
        try:
            self.client.request("block", reason=str(reason))
        except Exception:
            self.client.close()  # EOF independently revokes the host identity.

    def activate(self, invocation):
        self.check()
        try:
            self.client.request("activate", agent_id=invocation.security.agent_id,
                                context=invocation.context, invocation_id=invocation.id)
            self.active = invocation
        except BaseException as exc:
            self.block(str(exc))
            raise

    def deactivate(self):
        self.active = None
        if not self.blocked:
            try:
                self.client.request("deactivate")
            except BaseException as exc:
                self.block(str(exc))
                raise


def coordinator_for_runtime():
    path = os.environ.get("ABAC_IDENTITY_SOCKET")
    token = os.environ.get("ABAC_IDENTITY_TOKEN")
    if (os.environ.get("ABAC_IDENTITY_MODE") != "scoped"
            or os.environ.get("ABAC_WORKSPACE_RUNTIME") != "1"
            or os.environ.get("ABAC_NETWORK_MODE") != "proxy" or not path or not token):
        raise IdentityError("wrap_agent requires a managed scoped runtime with proxy networking; "
                            "launch with abac-run --identity-mode scoped")
    key = (os.getpid(), path, token)
    with _coordinators_lock:
        if key not in _coordinators:
            _coordinators[key] = Coordinator(IdentityClient(path, token))
        return _coordinators[key]


def current_invocation(agent_id=None, *, allow_suspended=False):
    invocation = _scope.get()
    if invocation is None:
        raise IdentityError("protected scoped execution requires security.wrap_agent()")
    invocation.coordinator.check()
    if (not invocation.alive or (not allow_suspended and invocation.coordinator.active is not invocation)
            or (agent_id is not None and invocation.security.agent_id != agent_id)):
        raise IdentityError("inactive or suspended agent invocation")
    return invocation


def _acquire(lock, coordinator):
    while not lock.acquire(timeout=0.05):
        coordinator.check()
    try:
        coordinator.check()
    except BaseException:
        lock.release()
        raise


def _handoff_work(parent):
    work = _job.get()
    chain = []
    while work is not None and work.owner is parent:
        chain.append(work)
        work = work.parent
    return chain


async def _aacquire(lock, coordinator):
    while not lock.acquire(blocking=False):
        coordinator.check()
        await asyncio.sleep(0.005)
    try:
        coordinator.check()
    except BaseException:
        lock.release()
        raise


@contextmanager
def tool_scope(agent_id):
    invocation = current_invocation(agent_id, allow_suspended=True)
    work = Work("tool handler")
    while True:
        _acquire(invocation.tools, invocation.coordinator)
        try:
            if invocation.admit_tool(work):
                break
        except BaseException:
            invocation.tools.release()
            raise
        invocation.tools.release()
        time.sleep(0.005)
    token = None
    try:
        current_invocation(agent_id)
        token = _job.set(work)
        yield
    finally:
        if token is not None:
            _job.reset(token)
        work.done.set()
        invocation.tools.release()


@asynccontextmanager
async def atool_scope(agent_id):
    invocation = current_invocation(agent_id, allow_suspended=True)
    work = Work("async tool handler")
    while True:
        await _aacquire(invocation.tools, invocation.coordinator)
        try:
            if invocation.admit_tool(work):
                break
        except BaseException:
            invocation.tools.release()
            raise
        invocation.tools.release()
        await asyncio.sleep(0.005)
    token = None
    try:
        current_invocation(agent_id)
        token = _job.set(work)
        yield
    finally:
        if token is not None:
            _job.reset(token)
        work.done.set()
        invocation.tools.release()


def spawn(security, coroutine):
    if not inspect.iscoroutine(coroutine):
        raise TypeError("spawn expects a coroutine object")
    try:
        invocation = current_invocation(security.agent_id)
        work = Work(getattr(coroutine, "__qualname__", "background coroutine"))
        invocation.add(work)
    except BaseException:
        if inspect.iscoroutine(coroutine):
            coroutine.close()
        raise

    async def run():
        token = _job.set(work)
        try:
            work.result = await coroutine
            return work.result
        except BaseException as exc:
            work.error = exc
            raise
        finally:
            _job.reset(token)
            work.done.set()

    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        coroutine.close()
        work.done.set()
        raise IdentityError("spawn requires an event loop; use an asynchronous agent invocation")
    runner = run()
    try:
        task = loop.create_task(runner)
    except BaseException:
        runner.close()
        coroutine.close()
        work.done.set()
        raise
    work.cancel = lambda: loop.call_soon_threadsafe(task.cancel)

    def finished(task):
        # Cancellation before the coroutine's first step still completes ownership.
        if task.cancelled():
            if inspect.iscoroutine(coroutine):
                coroutine.close()
            work.done.set()
        else:
            task.exception()  # Registry retains failures; avoid unobserved exceptions.

    task.add_done_callback(finished)
    return task


async def run_in_thread(security, callable_, *args, **kwargs):
    invocation = current_invocation(security.agent_id)
    work = Work(getattr(callable_, "__name__", "thread job"))
    invocation.add(work)
    context = contextvars.copy_context()

    def run():
        token = _job.set(work)
        try:
            work.result = callable_(*args, **kwargs)
        except BaseException as exc:
            work.error = exc
        finally:
            _job.reset(token)
            work.done.set()

    thread = threading.Thread(target=lambda: context.run(run), daemon=True,
                              name=f"abac-{work.label}")
    try:
        thread.start()
    except BaseException:
        work.done.set()
        raise
    while not work.done.is_set():
        await asyncio.sleep(0.005)
    if work.error:
        work.observed = True  # The awaiting caller receives and may handle this exception.
        raise work.error
    return work.result


async def run_process(security, argv, **kwargs):
    """Supervise a non-daemonizing command and its process group."""
    if not argv or isinstance(argv, (str, bytes)):
        raise ValueError("argv must be a nonempty argument sequence")
    if any(key in kwargs for key in ("start_new_session", "preexec_fn", "shell", "stdout", "stderr")):
        raise ValueError("managed commands own their process group and cannot use shell=True")

    def execute():
        invocation = current_invocation(security.agent_id)
        work = _job.get()
        proc = subprocess.Popen(argv, start_new_session=True, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, **kwargs)

        def terminate():
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass

        work.cancel = terminate
        if invocation.cancel_event.is_set():
            terminate()
        try:
            stdout, stderr = proc.communicate()
        except BaseException:
            terminate()
            proc.wait()
            raise
        finally:
            # A group surviving its leader is still owned work. Do not transfer identity.
            while True:
                try:
                    os.killpg(proc.pid, 0)
                except ProcessLookupError:
                    break
                time.sleep(0.005)
        return subprocess.CompletedProcess(argv, proc.returncode, stdout, stderr)

    return await run_in_thread(security, execute)


def managed_tool(security, tool):
    """Preserve a tool's model/schema while owning its sync-to-async fallback thread."""
    if not isinstance(tool, BaseTool):
        return tool
    synchronous = (type(tool)._arun is BaseTool._arun
                   or isinstance(tool, StructuredTool) and tool.coroutine is None)

    class ManagedTool(type(tool)):
        def invoke(self, input, config=None, **kwargs):
            current_invocation(security.agent_id)
            return super().invoke(input, config, **kwargs)

        async def ainvoke(self, input, config=None, **kwargs):
            current_invocation(security.agent_id)
            if synchronous:
                return await run_in_thread(security, super().invoke, input, config, **kwargs)
            return await super().ainvoke(input, config, **kwargs)

    # Reconstruct without serialization: schemas, callables and callbacks remain intact.
    protected = ManagedTool.model_construct(_fields_set=tool.model_fields_set, **tool.__dict__)
    if tool.__pydantic_private__:
        protected.__pydantic_private__ = dict(tool.__pydantic_private__)
    return protected


class ScopedAgent(Runnable):
    """A Runnable whose entire execution owns one external ABAC identity."""

    def __init__(self, security, runnable):
        if not isinstance(runnable, Runnable):
            raise TypeError("wrap_agent expects a LangChain Runnable")
        self.security = security
        self.runnable = runnable

    def get_input_schema(self, config=None):
        return self.runnable.get_input_schema(config)

    def get_output_schema(self, config=None):
        return self.runnable.get_output_schema(config)

    @contextmanager
    def _execution(self):
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            pass
        else:
            raise IdentityError("use ainvoke/astream inside an event loop; invoke would block cleanup")
        coordinator = coordinator_for_runtime()
        parent = _scope.get()
        if parent and parent.coordinator is not coordinator:
            raise IdentityError("cross-runtime nesting is unsupported")
        lock = parent.children if parent else coordinator.gate
        works = _handoff_work(parent) if parent else []
        for work in works:
            work.handoffs += 1
        acquired = False
        invocation = None
        token = None
        job_token = None
        try:
            _acquire(lock, coordinator)
            acquired = True
            if parent:
                current_invocation()
                with parent.lock:
                    parent.suspending = True
                parent.drain(exclude_handoffs=True)
                coordinator.audit("suspend", invocation_id=parent.id)
            invocation = Invocation(self.security, coordinator, parent)
            coordinator.activate(invocation)
            token = _scope.set(invocation)
            job_token = _job.set(None)
            yield
        finally:
            try:
                if invocation:
                    try:
                        invocation.drain()
                    finally:
                        invocation.alive = False
                        coordinator.deactivate()
                        if parent and not coordinator.blocked:
                            coordinator.activate(parent)
                            coordinator.audit("restore", invocation_id=parent.id)
            finally:
                if token is not None:
                    _scope.reset(token)
                if job_token is not None:
                    _job.reset(job_token)
                if acquired:
                    if parent:
                        with parent.lock:
                            parent.suspending = False
                    lock.release()
                for work in works:
                    work.handoffs -= 1

    @asynccontextmanager
    async def _aexecution(self):
        coordinator = coordinator_for_runtime()
        parent = _scope.get()
        if parent and parent.coordinator is not coordinator:
            raise IdentityError("cross-runtime nesting is unsupported")
        lock = parent.children if parent else coordinator.gate
        works = _handoff_work(parent) if parent else []
        for work in works:
            work.handoffs += 1
        acquired = False
        invocation = None
        token = None
        job_token = None
        try:
            await _aacquire(lock, coordinator)
            acquired = True
            if parent:
                current_invocation()
                with parent.lock:
                    parent.suspending = True
                _, cancelled = await _finish_despite_cancellation(parent.adrain(exclude_handoffs=True))
                if cancelled:
                    raise asyncio.CancelledError
                await asyncio.to_thread(coordinator.audit, "suspend", invocation_id=parent.id)
            invocation = Invocation(self.security, coordinator, parent)
            _, cancelled = await _finish_despite_cancellation(asyncio.to_thread(coordinator.activate, invocation))
            token = _scope.set(invocation)
            job_token = _job.set(None)
            if cancelled:
                raise asyncio.CancelledError
            yield
        finally:
            async def cleanup():
                if invocation:
                    try:
                        await invocation.adrain()
                    finally:
                        invocation.alive = False
                        await asyncio.to_thread(coordinator.deactivate)
                        if parent and not coordinator.blocked:
                            await asyncio.to_thread(coordinator.activate, parent)
                            await asyncio.to_thread(coordinator.audit, "restore", invocation_id=parent.id)

            cancelled = False
            try:
                _, cancelled = await _finish_despite_cancellation(cleanup())
            finally:
                if token is not None:
                    _scope.reset(token)
                if job_token is not None:
                    _job.reset(job_token)
                if acquired:
                    if parent:
                        with parent.lock:
                            parent.suspending = False
                    lock.release()
                for work in works:
                    work.handoffs -= 1
            if cancelled:
                raise asyncio.CancelledError

    def invoke(self, input, config=None, **kwargs):
        with self._execution():
            return self.runnable.invoke(input, config, **kwargs)

    async def ainvoke(self, input, config=None, **kwargs):
        async with self._aexecution():
            return await self.runnable.ainvoke(input, config, **kwargs)

    def stream(self, input, config=None, **kwargs):
        with self._execution():
            iterator = self.runnable.stream(input, config, **kwargs)
            try:
                yield from iterator
            finally:
                iterator.close()

    async def astream(self, input, config=None, **kwargs):
        async with self._aexecution():
            iterator = self.runnable.astream(input, config, **kwargs)
            try:
                async for chunk in iterator:
                    yield chunk
            finally:
                await iterator.aclose()

    async def astream_events(self, input, config=None, **kwargs):
        async with self._aexecution():
            iterator = self.runnable.astream_events(input, config, **kwargs)
            try:
                async for chunk in iterator:
                    yield chunk
            finally:
                await iterator.aclose()
