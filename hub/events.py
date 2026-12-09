"""Per-case Server-Sent Events fan-out and presence.

Events carry ids and who acted, not the OpenCTI content itself: each open map re-fetches what changed with
its own analyst's token, so OpenCTI's permissions and markings still decide what every teammate sees.
"""
from __future__ import annotations

import asyncio
import itertools
import json
import time
from dataclasses import dataclass, field

EVENT_TYPES = {"step.created", "step.updated", "step.deleted", "host.linked", "host.status", "note.created",
               "note.attached", "snapshot.published", "manual.created", "manual.updated", "manual.deleted", "presence", "hello"}
QUEUE_MAX = 200


@dataclass
class Subscriber:
    sid: int
    case_id: str
    user_id: str
    name: str
    queue: asyncio.Queue = field(default_factory=lambda: asyncio.Queue(maxsize=QUEUE_MAX))
    since: float = field(default_factory=time.time)


class EventBus:
    def __init__(self):
        self._subs: dict[str, dict[int, Subscriber]] = {}
        self._ids = itertools.count(1)
        self._seq = itertools.count(1)

    def subscribe(self, case_id: str, user_id: str, name: str) -> Subscriber:
        s = Subscriber(next(self._ids), case_id, user_id, name)
        self._subs.setdefault(case_id, {})[s.sid] = s
        self._presence_changed(case_id)
        return s

    def unsubscribe(self, sub: Subscriber) -> None:
        subs = self._subs.get(sub.case_id) or {}
        if subs.pop(sub.sid, None) is not None:
            if not subs:
                self._subs.pop(sub.case_id, None)
            self._presence_changed(sub.case_id)

    def presence(self, case_id: str) -> list[dict]:
        seen: dict[str, dict] = {}
        for s in (self._subs.get(case_id) or {}).values():
            if s.user_id not in seen:
                seen[s.user_id] = {"id": s.user_id, "name": s.name, "since": s.since}
        return sorted(seen.values(), key=lambda p: p["since"])

    def subscriber_count(self, case_id: str | None = None) -> int:
        if case_id is not None:
            return len(self._subs.get(case_id) or {})
        return sum(len(v) for v in self._subs.values())

    def publish(self, case_id: str, etype: str, data: dict | None = None, by: str | None = None) -> int:
        if etype not in EVENT_TYPES:
            raise ValueError(f"unknown event type {etype}")
        msg = {"id": next(self._seq), "type": etype, "case": case_id, "by": by, "ts": time.time(), **(data or {})}
        n = 0
        for s in list((self._subs.get(case_id) or {}).values()):
            try:
                s.queue.put_nowait(msg)
                n += 1
            except asyncio.QueueFull:   # a stalled tab: drop the oldest, keep the newest
                try:
                    s.queue.get_nowait()
                    s.queue.put_nowait(msg)
                except (asyncio.QueueEmpty, asyncio.QueueFull):
                    pass
        return n

    def _presence_changed(self, case_id: str) -> None:
        try:
            self.publish(case_id, "presence", {"users": self.presence(case_id)})
        except RuntimeError:
            pass


def sse(msg: dict) -> str:
    return f"id: {msg.get('id', '')}\nevent: {msg['type']}\ndata: {json.dumps(msg, separators=(',', ':'), default=str)}\n\n"
