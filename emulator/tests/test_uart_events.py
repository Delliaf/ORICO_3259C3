import itertools
import unittest
from emulator.tools.uart_events import validate_uart_history as validate

MODES = ('w2-uart', 'w2-copy', 'w2-return')
DELAYS = (1, 2, 9, 16, 64, 1000)


class UartHistoryTests(unittest.TestCase):
    def test_valid_history_matrix(self):
        for mode, delay, start, count in itertools.product(MODES, DELAYS, (0, 5, 40000), range(5)):
            pcs = (0xdce1, 0xdcf7) if mode == 'w2-return' else (0xdce1,)
            history = []
            tick = start
            validate((), delay, None, tick, 0x52, mode)
            for i in range(count):
                tx = tick + 1
                history.append(('tx', tx, pcs[i % len(pcs)]))
                due = tx + delay
                for now in (tx, due - 1, due):
                    validate(tuple(history), delay, due, now, 0x50, mode)
                history.append(('complete', due, 0xdcd9))
                tick = due
                for scon in (0x50, 0x52):
                    validate(tuple(history), delay, None, tick, scon, mode)
        for mode, start in itertools.product(MODES, (1, 11, 40001)):
            validate((('tx', start, 0xdce1),), None, None, start + 4096, 0x50, mode)
            validate((), None, None, start, 0x52, mode)

    def test_completion_mutations(self):
        for mode, delay, start in itertools.product(MODES, DELAYS, (1, 11, 40001)):
            tx = ('tx', start, 0xdce1)
            due = start + delay
            done = ('complete', due, 0xdcd9)
            valid = (tx, done)
            bad = [
                ((tx, ('complete', due - 1, 0xdcd9)), delay, None, due + 2, 0x52),
                ((tx, ('complete', due + 1, 0xdcd9)), delay, None, due + 2, 0x52),
                (valid, None, None, due + 2, 0x52),
                ((done,), delay, None, due, 0x52),
                ((tx, tx), delay, due, start, 0x50),
                ((tx,), delay, None, start, 0x50),
                ((tx,), delay, due + 1, start, 0x50),
                ((tx,), delay, due, due + 1, 0x50),
                ((tx,), delay, due, start, 0x52),
                ((tx,), None, None, start, 0x52),
                (valid, delay, due, due, 0x52),
                (valid, delay, None, due - 1, 0x52),
                ((tx, done, ('tx', due, 0xdce1)), delay, due + delay, due, 0x50),
            ]
            for args in bad:
                with self.assertRaises(ValueError):
                    validate(*args, mode)

    def test_types_and_profile(self):
        for event in (('tx', True, 0xdce1), ('tx', 0, 0xdce1), ('tx', 1, True),
                      ('tx', 1, 0xdce0), ('tx', 1, 65536), ('tx', 1), ['tx', 1, 0xdce1],
                      ('unknown', 1, 0xdce1)):
            with self.assertRaises(ValueError):
                validate((event,), 2, 3, 1, 0x50, 'w2-return')
        for mode in ('w2-uart', 'w2-copy'):
            with self.assertRaises(ValueError):
                validate((('tx', 1, 0xdcf7),), 2, 3, 1, 0x50, mode)
        validate((('tx', 1, 0xdcf7),), 2, 3, 1, 0x50, 'w2-return')
        for delay in (True, 0, 1001, -1, '2'):
            with self.assertRaises(ValueError):
                validate((), delay, None, 1, 0x52, 'w2-return')
        for pending in (True, 0, '3'):
            with self.assertRaises(ValueError):
                validate((), 2, pending, 1, 0x52, 'w2-return')

    def test_adapter_atomic_restore_and_due_boundary(self):
        from dataclasses import dataclass, replace
        from emulator.tools.w2_boot_uart import UartBoot

        @dataclass(frozen=True)
        class Tick:
            tick: int

        @dataclass(frozen=True)
        class State:
            bus: Tick
            sfr: bytes

        class Bus:
            tick = 8
            def step(self, cpu):
                self.tick += 1
                return {'reason': 'ok', 'pc': 0x1000, 'opcode': 0, 'next_pc': 0x1001}

        class CPU:
            startup_latches = 'w2-return'
            irq = None
            pc = 0x1000
            def __init__(self, bus):
                self.bus = bus
                self.sfr = bytes(24) + bytes((0x50,)) + bytes(103)
                self.restores = 0
            def snapshot(self):
                return State(Tick(self.bus.tick), self.sfr)
            def restore(self, s):
                self.restores += 1
                self.bus.tick = s.bus.tick
                self.sfr = s.sfr

        b = Bus()
        c = CPU(b)
        u = UartBoot(c, b, 2)
        b.tick = 10
        u.events = [('tx', 9, 0xdcf7)]
        u.pending = 11
        before = u.snapshot()
        for bad in (replace(before, pending=12),
                    replace(before, events=(('tx', 9, 0xdcf7), ('complete', 10, 0x1000)), pending=None),
                    replace(before, cpu=replace(before.cpu, sfr=bytes(24)+bytes((0x52,))+bytes(103)))):
            with self.assertRaises(ValueError):
                u.restore(bad)
            self.assertEqual(u.snapshot(), before)
            self.assertEqual(c.restores, 0)
        u.step()
        boundary = u.snapshot()
        self.assertEqual(boundary.cpu.bus.tick, boundary.pending)
        u.restore(boundary)
        u.step()
        end = u.snapshot()
        self.assertEqual(end.events[-1], ('complete', 11, 0x1000))
        self.assertIsNone(end.pending)
        u.restore(boundary)
        u.step()
        self.assertEqual(u.snapshot(), end)
        u.restore(before)
        b.tick = 12
        with self.assertRaises(RuntimeError):
            u.step()
        self.assertEqual(u.pending, 11)

    def test_epoch_history_matrix(self):
        for mode, delay, start in itertools.product(MODES, DELAYS, (0, 5, 40000)):
            tx = start + 1
            due = tx + delay
            valid = (('tx', tx, 0xdce1), ('complete', due, 0xdcd9))
            validate(valid, delay, None, due, 0x52, mode, start_tick=start)
            validate((), delay, None, start, 0x52, mode, start_tick=start)
            validate((valid[0],), delay, due, due, 0x50, mode, start_tick=start)
            for events, pending, tick, origin in (
                (valid, None, due, tx),
                ((valid[0],), due, due, tx),
                ((), None, start, start + 1),
                ((), None, start, -1),
                ((), None, start, False),
                ((), None, start, '0'),
            ):
                with self.assertRaises(ValueError):
                    validate(events, delay, pending, tick, 0x50, mode, start_tick=origin)

    def test_cross_epoch_restore_is_atomic(self):
        from dataclasses import dataclass, replace
        from emulator.tools.w2_boot_uart import UartBoot

        @dataclass(frozen=True)
        class Tick:
            tick: int

        @dataclass(frozen=True)
        class State:
            bus: Tick
            sfr: bytes

        class Bus:
            tick = 20

        class CPU:
            startup_latches = 'w2-return'
            irq = None
            def __init__(self, bus):
                self.bus = bus
                self.restores = 0
            def snapshot(self):
                return State(Tick(self.bus.tick), bytes(24)+bytes((0x52,))+bytes(103))
            def restore(self, s):
                self.restores += 1
                self.bus.tick = s.bus.tick

        b = Bus()
        c = CPU(b)
        first = UartBoot(c, b, 2)
        b.tick = 30
        old = first.snapshot()
        second = UartBoot(c, b, 2)
        b.tick = 40
        before = second.snapshot()
        for bad in (
            old,
            replace(before, start_tick=True),
            replace(before, cpu=replace(before.cpu, bus=Tick(29))),
            replace(before, events=(('tx', 29, 0xdce1), ('complete', 31, 0xdcd9))),
            replace(before, events=(('tx', 30, 0xdce1), ('complete', 32, 0xdcd9))),
        ):
            with self.assertRaises(ValueError):
                second.restore(bad)
            self.assertEqual(second.snapshot(), before)
            self.assertEqual(c.restores, 0)
        second.restore(before)
        self.assertEqual(second.snapshot(), before)
        self.assertEqual(c.restores, 1)
