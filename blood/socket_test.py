"""Run bare Pulse with no bridge on PATH against a disposable Unix listener."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import socket
import time
import struct
import subprocess
import tempfile

from live_pty_test import terminal
from pty_test import read


def receive(peer, count):
    data = bytearray()
    while len(data) < count:
        chunk = peer.recv(count - len(data))
        assert chunk
        data.extend(chunk)
    return data


def frame(peer):
    size, = struct.unpack(">I", receive(peer, 4))
    assert 0 < size < 4096
    return json.loads(receive(peer, size))


def reply(peer, **fields):
    payload = json.dumps(fields).encode()
    peer.sendall(struct.pack(">I", len(payload)) + payload)


def older_daemon(listener, env):
    with terminal(env, exit_code=1) as (master, proc):
        peer, _ = listener.accept()
        with peer:
            peer.settimeout(2)
            assert frame(peer)["type"] == "hello"
            reply(peer, type="hello", protocol=1, server="old", role="operator",
                  log_id="01941234-0abc-7000-8000-111111111111", heartbeat_ms=1000)
            request = frame(peer)
            assert request["body"]["method"] == "subscribe_management"
            reply(peer, type="error", id=request["id"], code="unknown_method",
                  message="synthetic")
            error = read(master, b"unknown_method")
            assert b"on local" in error and b"subscribe_management" in error, error
            assert peer.recv(1) == b""


def sessions(listener, env):
    first = "01941234-0abc-7000-8000-111111111111"
    second = "01941234-0abc-7000-8000-222222222222"
    project = "01941234-0abc-7000-8000-333333333333"
    bot = "11941234-0abc-7000-8000-444444444444"
    rows = [dict(id=first, title="One\nline", project=project, archived=False),
            dict(id=second, title="Two", project=project, archived=True),
            dict(id=bot, title="Standing", project=project, archived=False, bot=bot)]

    def hello(peer, log=project):
        peer.settimeout(3)
        assert frame(peer)["type"] == "hello"
        reply(peer, type="hello", protocol=1, server="test", role="operator",
              log_id=log, heartbeat_ms=5000)

    def catalog():
        with listener.accept()[0] as peer:
            hello(peer)
            request = frame(peer)["body"]
            assert request["method"] == "subscribe_management"
            reply(peer, type="snapshot", subscription=request["subscription"],
                  sequence=1, body=dict(kind="shell", threads=rows))

    for args, code, expected in [
        (["sessions"], 0, f"{first}  One line\n{second}  Two [archived]\n"),
        (["attach", "--session", first[:8]], 1, "ambiguous session"),
        (["attach", "--session", bot], 1, "no matching session"),
    ]:
        with subprocess.Popen(["pulse", *args], env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            catalog()
            out, err = proc.communicate(timeout=4)
            assert proc.returncode == code, (out, err)
            if code:
                assert not out and expected.encode() in err
            else:
                assert out == expected.encode(), out

    with terminal(env, "attach", "--session", first, exit_code=1) as (fd, _):
        catalog()
        with listener.accept()[0] as peer:
            hello(peer, log=second)
            read(fd, b"changed")
            assert peer.recv(1) == b""  # No subscription to the replacement.

    for wanted in (first, second, first):
        # Keep the peer open through Ctrl-Q and terminal restoration.
        with ExitStack() as sockets, terminal(env, "attach", "--session", wanted[:25]) as (fd, _):
            catalog()
            peer = sockets.enter_context(listener.accept()[0])
            hello(peer)
            request = frame(peer)["body"]
            assert request["target"] == dict(kind="thread", thread=wanted)
            assert frame(peer)["type"] == "credit"
            thread = dict(id=wanted, project=project, turns=[], requests=[], items=[])
            reply(peer, type="snapshot", subscription=request["subscription"], sequence=2,
                  body=dict(kind="thread", stream=dict(id=wanted, version=1, thread=thread)))
            assert wanted.encode() in read(fd, b"Write a message")
            os.write(fd, b"unsent")
            read(fd, b"unsent")


def exercise(root):
    env = dict(PATH=str(Path.cwd()), HOME=str(root), XDG_RUNTIME_DIR=str(root))
    path = root / "botd/server.sock"
    path.parent.mkdir()
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(path))
        listener.listen()
        listener.settimeout(2)
        with subprocess.Popen(["pulse"], stdin=subprocess.DEVNULL, env=env,
                              stderr=subprocess.PIPE) as proc:
            try:
                peer, _ = listener.accept()
                with peer:
                    peer.settimeout(2)
                    hello = frame(peer)
                    assert hello["type"] == "hello" and hello["protocol"] == 1, hello
                assert proc.wait(timeout=3) == 1
            finally:
                if proc.poll() is None:
                    proc.kill()
        sessions(listener, env)
        older_daemon(listener, env)
        # Do not let a partial frame extend the initial hello deadline.
        with terminal(env, exit_code=1) as (master, proc):
            peer, _ = listener.accept()
            with peer:
                peer.settimeout(2)
                assert frame(peer)["type"] == "hello"
                peer.sendall(b"\x00")
                started = time.monotonic()
                read(master, b"Error:", timeout=8)
                assert time.monotonic() - started >= 4
        result = subprocess.run(["pulse", "--host", "missing"], env=env,
                                capture_output=True, timeout=3)
        assert result.returncode == 1 and b"PULSE_ROUTE" in result.stderr
        listener.setblocking(False)
        try:
            listener.accept()
        except BlockingIOError:
            pass
        else:
            raise AssertionError("named route reached local socket")
    tcp_remote_and_features(env)


def tcp_remote_and_features(env):
    """Exercise remote TCP + token auth, turn_primed, 3-option Unicode approval, and free-text decision."""
    tid = "01941234-0abc-7000-8000-555555555555"
    proj = "01941234-0abc-7000-8000-333333333333"
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        listener.listen()
        listener.settimeout(4)
        tcp_env = dict(env, TERM="xterm-256color", COLORTERM="truecolor")
        with ExitStack() as sockets, terminal(tcp_env, "--host", "nas", "--endpoint", f"tcp://127.0.0.1:{port}",
                      "--token", "nas-secret-token", "attach", "--thread", tid) as (fd, _):
            peer = sockets.enter_context(listener.accept()[0])
            peer.settimeout(4)
            hello = frame(peer)
            assert hello["type"] == "hello" and hello.get("token") == "nas-secret-token", hello
            reply(peer, type="hello", protocol=1, server="nas", role="operator",
                  log_id=proj, heartbeat_ms=5000)
            sub = frame(peer)
            assert sub["body"]["method"] == "subscribe", sub
            assert frame(peer)["type"] == "credit"
            thread_obj = dict(
                id=tid, project=proj, title="Remote Build",
                turns=[dict(id="u1", state=dict(phase="running"))],
                items=[],
                requests=[dict(
                    id="req1", turn="u1",
                    details=dict(
                        kind="approval",
                        summary="Approve remote build on NAS",
                        options=[
                            dict(id="once", label="Allow once"),
                            dict(id="session", label="Allow session"),
                            dict(id="always", label="Allow always ✓"),
                        ],
                    ),
                )],
                decisions=[dict(
                    id="dec1", state="open",
                    question="Enter release note",
                    options=[],
                )],
            )
            reply(peer, type="snapshot", subscription=sub["body"]["subscription"], sequence=1,
                  body=dict(kind="thread", stream=dict(id=tid, version=1, thread=thread_obj)))
            reply(peer, type="event", subscription=sub["body"]["subscription"], previous=1, sequence=2,
                  body=dict(kind="thread", version=2, event=dict(
                      type="turn_primed", turn="u1", item_count=4, degraded=False)))
            frame_out = read(fd, b"Memory  4 primed")
            assert b"Remote Build" in frame_out and b"Pending (2)" in frame_out, frame_out
            assert b"botui" not in frame_out
            # Answer 3rd option ("Allow always ✓") via Tab -> 3 -> Enter.
            os.write(fd, b"\t")
            read(fd, b"3  Allow always")
            os.write(fd, b"3")
            read(fd, b"Confirm  Allow always")
            os.write(fd, b"\r")
            ans_req = frame(peer)
            assert ans_req["body"]["command"]["type"] == "answer_request", ans_req
            assert ans_req["body"]["command"]["answer"]["option"] == "always", ans_req
            reply(peer, type="response", id=ans_req["id"], body=dict(kind="outcome", result="accepted", events=1))
            reply(peer, type="event", subscription=sub["body"]["subscription"], previous=2, sequence=3,
                  body=dict(kind="thread", version=3, event=dict(
                      type="request_resolved", turn="u1", request="req1",
                      resolution=dict(kind="answered", answer=dict(kind="choose", option="always")))))
            read(fd, b"Enter release note")
            # Now answer the open free-text agent decision `dec1` via Tab -> text -> Enter.
            os.write(fd, b"\t")
            read(fd, b"Free-text answer")
            os.write(fd, b"Ship Highlands v1\r")
            txt_req = frame(peer)
            assert txt_req["body"]["command"]["type"] == "answer_decision", txt_req
            assert txt_req["body"]["command"]["answer"] == dict(kind="text", text="Ship Highlands v1"), txt_req
            reply(peer, type="response", id=txt_req["id"], body=dict(kind="outcome", result="accepted", events=1))
            reply(peer, type="event", subscription=sub["body"]["subscription"], previous=3, sequence=4,
                  body=dict(kind="thread", version=4, event=dict(
                      type="decision_answered", decision="dec1",
                      answer=dict(kind="text", text="Ship Highlands v1"))))
            read(fd, b"Decision recorded")


with tempfile.TemporaryDirectory() as work:
    exercise(Path(work))
print("Pulse local socket + remote TCP passed")
