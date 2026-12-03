"""Source-only native composition of CPU, stack, startup bus and UART replay.

Synthetic instructions assembled from the public 8051 instruction set and the
existing adapter's explicit site contract. No original image or code reads.
"""
import itertools
import unittest
from dataclasses import replace
from emulator.runner import CpuSession
from emulator.tools.w2_startup import W2StartupBus
from emulator.tools.w2_boot_uart import UartBoot

MODES = ('w2-uart', 'w2-copy', 'w2-return')
DELAYS = (1, 2, 9, 16, 64, 1000)
START = 0x100
VALUES = (0x19, 0xA6, 0x53)


def fixture(second):
    # Three ordinary calls with independently selected data bytes. The
    # subroutine placement exercises the explicitly permitted SFR sites.
    code = bytearray(0xdd00)
    sites = (0xdcd9, 0xdcef if second else 0xdcd9, 0xdcd9)
    caller = bytearray()
    for value, site in zip(VALUES, sites):
        caller.extend((0x7f, value, 0x12, site >> 8, site & 255))
    terminal = START + len(caller)
    code[START:terminal] = caller
    code[terminal:terminal+2] = bytes((0x80, 0xfe))
    for site in (0xdcd9, 0xdcef):
        # Read modeled SCON, poll TI, clear TI, write R7, RET.
        code[site:site+11] = bytes.fromhex('e5 98 30 e1 fb 53 98 fd 8f 99 22')
    return bytes(code), terminal


def initialize(cpu, bus, bank, origin, ti):
    s = cpu.snapshot()
    sfr = bytearray(s.sfr)
    sfr[1] = 0x5f
    sfr[0x50] = bank * 8
    sfr[0x18] = 0x52 if ti else 0x50
    cpu.restore(replace(s, sfr=bytes(sfr)))
    for _ in range(origin):
        assert bus.step(cpu)['reason'] == 'ok'
    assert cpu.pc == START and bus.tick == origin


class NativeUartCompositionTests(unittest.TestCase):
    def test_native_finite_completion_and_replay(self):
        for mode, delay, bank, origin in itertools.product(MODES, DELAYS, range(4), (0, 5)):
            with self.subTest(mode=mode, delay=delay, bank=bank, origin=origin):
                code, terminal = fixture(mode == 'w2-return')
                bus = W2StartupBus()
                with CpuSession(code, START-origin, bus=bus, ie_map=(), startup_latches=mode) as cpu:
                    initialize(cpu, bus, bank, origin, True)
                    uart = UartBoot(cpu, bus, delay)
                    before = uart.snapshot()

                    def finish():
                        sent, returns, due_frames = [], [], []
                        for _ in range(4*delay+128):
                            if cpu.pc == terminal and uart.pending is None:
                                break
                            if uart.pending == bus.tick:
                                due_frames.append(uart.snapshot())
                            f = uart.step()
                            self.assertEqual(f['reason'], 'ok', f)
                            if f['pc'] in (0xdce1, 0xdcf7):
                                sent.append(cpu.state()['sfr'][0x19])
                            if f['opcode'] == 0x22:
                                returns.append(f['next_pc'])
                                self.assertEqual(cpu.state()['sfr'][1], 0x5f)
                        else:
                            self.fail('finite UART did not finish')
                        self.assertEqual(sent, list(VALUES))
                        self.assertEqual(returns, [START+5, START+10, terminal])
                        self.assertEqual(len(due_frames), 3)
                        events = uart.events
                        self.assertEqual(len(events), 6)
                        self.assertEqual([x[2] for x in events[::2]],
                                         [0xdce1, 0xdcf7 if mode == 'w2-return' else 0xdce1, 0xdce1])
                        self.assertEqual([b[1]-a[1] for a,b in zip(events[::2],events[1::2])], [delay]*3)
                        self.assertEqual(cpu.state()['sfr'][0x18], 0x52)
                        self.assertEqual(cpu.state()['sfr'][0x50]&0x18, bank*8)
                        self.assertEqual(bus.trace, [])
                        return uart.snapshot(), due_frames

                    end, frames = finish()
                    uart.restore(before)
                    self.assertEqual(finish(), (end, frames))
                    # Restore each native snapshot exactly on its due boundary.
                    for frame in frames:
                        uart.restore(frame)
                        self.assertEqual(uart.snapshot(), frame)
                        uart.step()
                        self.assertEqual(uart.events[-1][:2], ('complete', frame.pending))
                        self.assertIsNone(uart.pending)
                    uart.restore(end)
                    for bad in (replace(end, start_tick=origin+1),
                                replace(end, events=end.events[:-1], pending=None),
                                replace(end, events=end.events[:1]+(('complete',end.events[1][1]-1,end.events[1][2]),)+end.events[2:])):
                        with self.assertRaises(ValueError):
                            uart.restore(bad)
                        self.assertEqual(uart.snapshot(), end)

    def test_native_withheld_initial_or_completion(self):
        for mode, bank, ti in itertools.product(MODES, range(4), (False, True)):
            with self.subTest(mode=mode, bank=bank, ti=ti):
                code, _ = fixture(mode == 'w2-return')
                bus = W2StartupBus()
                with CpuSession(code, START, bus=bus, ie_map=(), startup_latches=mode) as cpu:
                    initialize(cpu, bus, bank, 0, ti)
                    uart = UartBoot(cpu, bus, None)
                    before = uart.snapshot()
                    r = uart.run(128)
                    end = uart.snapshot()
                    self.assertEqual(r['stop'], 'budget')
                    self.assertIn(cpu.pc, (0xdcd9,0xdcdb,0xdcef,0xdcf1))
                    self.assertEqual(len(uart.events), int(ti))
                    self.assertIsNone(uart.pending)
                    self.assertEqual(cpu.state()['sfr'][0x18], 0x50)
                    self.assertEqual(cpu.state()['sfr'][1], 0x61)
                    self.assertEqual(bus.trace, [])
                    uart.restore(before)
                    self.assertEqual(uart.run(128), r)
                    self.assertEqual(uart.snapshot(), end)

    def test_old_profile_denies_second_helper(self):
        for mode, bank in itertools.product(MODES[:2], range(4)):
            with self.subTest(mode=mode, bank=bank):
                code, _ = fixture(True)
                bus = W2StartupBus()
                with CpuSession(code, START, bus=bus, ie_map=(), startup_latches=mode) as cpu:
                    initialize(cpu, bus, bank, 0, True)
                    uart = UartBoot(cpu, bus, 2)
                    for _ in range(64):
                        if cpu.pc == 0xdcef:
                            break
                        self.assertEqual(uart.step()['reason'], 'ok')
                    else:
                        self.fail('did not reach second helper')
                    before = uart.snapshot()
                    f = uart.step()
                    self.assertEqual((f['pc'],f['address'],f['reason']), (0xdcef,0x98,'unmodeled-sfr'))
                    self.assertEqual(uart.snapshot(), before)


if __name__ == '__main__':
    unittest.main()
