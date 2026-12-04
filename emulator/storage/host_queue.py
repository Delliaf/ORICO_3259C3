"""Offline asynchronous host-task oracle; NOT UAS wire or original firmware.
Explicit LUN routing, bounded global tags, immutable outbound data, and
completion ownership until consumption. No inferred hardware mapping.
"""
from dataclasses import dataclass
from .ata import Request, FLUSH_EXT, UNC, IDNF
from .dma import DmaAdapter, DmaState, Span
from .scheduler import READ_FPDMA, WRITE_FPDMA, MAX_TICK, QueueRejected, bounded
from .media import SECTOR
from .scsi import GOOD, CHECK, MEDIUM_READ, LBA_RANGE, ABORTED, Response


@dataclass(frozen=True)
class Ticket:
    tag: int
    serial: int


@dataclass(frozen=True)
class Task:
    ticket: Ticket
    lun: int
    operation: str
    lba: int
    count: int
    fua: bool


@dataclass(frozen=True)
class HostQueueState:
    dma: DmaState
    identity: tuple
    tasks: tuple


class HostQueue:
    """Exclusive DMA consumer; one fixed memory slot per host tag.

    This is a semantic queue oracle for future transport integration, not
    command IU decoding, task-management IU, endpoint or physical NCQ mapping.
    """
    def __init__(self, dma, *, lun_to_port=(0, 1), depth=4):
        if not isinstance(dma, DmaAdapter):
            raise TypeError('DMA required')
        if type(lun_to_port) is not tuple or len(lun_to_port) != 2 or any(type(p) is not int for p in lun_to_port) or set(lun_to_port) != {0, 1}:
            raise ValueError('explicit distinct LUN routes required')
        self.depth = bounded(depth, 1, 32, 'host queue depth')
        self.slot_blocks = min(65535, dma.memory_size // (self.depth * SECTOR))
        if not self.slot_blocks:
            raise ValueError('insufficient DMA memory')
        if dma._transfers or dma.scheduler._pending or dma.scheduler._completed:
            raise ValueError('exclusive idle DMA required')
        self.dma = dma
        self.lun_to_port = lun_to_port
        self.identity = (lun_to_port, depth, self.slot_blocks)
        self._tasks = {}

    def _plan(self, tag, operation, lba, count, fua):
        bounded(tag, 1, self.depth, 'host tag')
        if type(fua) is not bool:
            raise ValueError('invalid FUA')
        if operation == 'flush':
            if type(lba) is not int or lba != 0 or type(count) is not int or count != 0 or fua:
                raise ValueError('whole-medium flush only')
            return Request(FLUSH_EXT), ()
        if operation not in ('read', 'write') or (fua and operation != 'write'):
            raise ValueError('unsupported task')
        bounded(lba, 0, (1 << 48)-1, 'LBA')
        bounded(count, 1, min(self.slot_blocks, (1 << 48)-lba), 'block count')
        return (Request(READ_FPDMA if operation == 'read' else WRITE_FPDMA, lba, count),
                (Span((tag-1)*self.slot_blocks*SECTOR, count*SECTOR),))

    def submit(self, tag, lun, operation, *, lba=0, count=0, data=b'', fua=False, latency=1, timeout=100):
        port = self.lun_to_port[bounded(lun, 0, 1, 'LUN')]
        request, spans = self._plan(tag, operation, lba, count, fua)
        if type(data) is not bytes or len(data) != (count*SECTOR if operation == 'write' else 0):
            raise ValueError('invalid outbound payload')
        if tag in self._tasks:
            raise QueueRejected('host-tag-in-use')
        # No observable buffer mutation on rejected submissions.
        old = None
        if data:
            old = self.dma.read_memory(spans[0].address, spans[0].length)
            self.dma.write_memory(spans[0].address, data)
        try:
            serial = self.dma.submit(port, tag-1, request, spans, latency=latency, timeout=timeout, fua=fua)
        except Exception:
            if old is not None:
                self.dma.write_memory(spans[0].address, old)
            raise
        ticket = Ticket(tag, serial)
        self._tasks[tag] = Task(ticket, lun, operation, lba, count, fua)
        return ticket

    def _owner(self, ticket):
        if not isinstance(ticket, Ticket):
            raise ValueError('ticket required')
        bounded(ticket.tag, 1, self.depth, 'host tag')
        bounded(ticket.serial, 0, MAX_TICK-1, 'serial')
        task = self._tasks.get(ticket.tag)
        if task is None or task.ticket != ticket:
            raise QueueRejected('host-ticket-not-found')
        return task

    def ready(self):
        return tuple(self._tasks[c.tag+1].ticket for c in self.dma.scheduler.completions())

    def take(self, ticket):
        task = self._owner(ticket)
        port = self.lun_to_port[task.lun]
        _, spans = self._plan(ticket.tag, task.operation, task.lba, task.count, task.fua)
        c = self.dma.take(port, ticket.tag-1, ticket.serial)
        del self._tasks[ticket.tag]
        r = c.result
        length = task.count*SECTOR
        if r.ok:
            payload = self.dma.read_memory(spans[0].address, length) if task.operation == 'read' else b''
            return Response(GOOD, payload, 0, serial=ticket.serial)
        if r.status is None:
            return Response(None, b'', length, detail=r.detail, serial=ticket.serial)
        sense = MEDIUM_READ if r.error == UNC and task.operation == 'read' else LBA_RANGE if r.error == IDNF else ABORTED
        return Response(CHECK, b'', length, sense, r.detail, ticket.serial)

    def abort(self, ticket):
        task = self._owner(ticket)
        self.dma.abort(self.lun_to_port[task.lun], ticket.tag-1, ticket.serial)

    def reset_lun(self, lun):
        self.dma.reset_port(self.lun_to_port[bounded(lun, 0, 1, 'LUN')])

    def disconnect(self, lun, *, power_loss=False):
        self.dma.disconnect(self.lun_to_port[bounded(lun, 0, 1, 'LUN')], power_loss=power_loss)

    def reconnect(self, lun, *, power_on=False):
        self.dma.reconnect(self.lun_to_port[bounded(lun, 0, 1, 'LUN')], power_on=power_on)

    def advance(self, ticks=1):
        return self.dma.advance(ticks)

    def _validate(self, state):
        if not isinstance(state, HostQueueState) or state.identity != self.identity or type(state.tasks) is not tuple:
            raise ValueError('invalid host queue identity')
        transfers = self.dma._validate_state(state.dma)
        pending = {(q.port,q.tag): q for q in state.dma.scheduler.pending}
        owners = {}
        for task in state.tasks:
            if not isinstance(task, Task) or not isinstance(task.ticket, Ticket):
                raise ValueError('invalid host task')
            ticket = task.ticket
            port = self.lun_to_port[bounded(task.lun, 0, 1, 'LUN')]
            req, spans = self._plan(ticket.tag, task.operation, task.lba, task.count, task.fua)
            bounded(ticket.serial, 0, MAX_TICK-1, 'serial')
            key = (port, ticket.tag-1)
            t = transfers.pop(key, None)
            if ticket.tag in owners or t is None or t.serial != ticket.serial or t.spans != spans:
                raise ValueError('host ownership mismatch')
            if (t.request.opcode, t.request.lba, t.request.count, t.request.feature) != (req.opcode, req.lba, req.count, req.feature):
                raise ValueError('host request mismatch')
            if key in pending and pending[key].fua != task.fua:
                raise ValueError('host FUA mismatch')
            owners[ticket.tag] = task
        if transfers:
            raise ValueError('unowned DMA task')
        return owners

    def snapshot(self):
        state = HostQueueState(self.dma.snapshot(), self.identity,
                               tuple(sorted(self._tasks.values(), key=lambda t: t.ticket.serial)))
        self._validate(state)
        return state

    def restore(self, state):
        owners = self._validate(state)
        self.dma.restore(state.dma)
        self._tasks = owners

