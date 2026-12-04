"""Validate the bounded UART observation history independently of native CPU I/O.

Ticks are retired instructions in the exclusively driven UartBoot session.
This is a deterministic replay contract, not a physical UART timing model.
"""


def validate_uart_history(events, delay, pending, tick, scon, mode, *, start_tick=0):
    if mode not in ('w2-uart', 'w2-copy', 'w2-return'):
        raise ValueError('invalid UART profile')
    if delay is not None and (type(delay) is not int or not 1 <= delay <= 1000):
        raise ValueError('invalid UART delay')
    if type(events) is not tuple or type(tick) is not int or tick < 0:
        raise ValueError('invalid UART history')
    if type(scon) is not int or not 0 <= scon <= 255:
        raise ValueError('invalid UART latch')
    if pending is not None and (type(pending) is not int or pending < tick):
        raise ValueError('invalid pending completion')

    if type(start_tick) is not int or not 0 <= start_tick <= tick:
        raise ValueError('invalid UART observation epoch')

    last = start_tick
    outstanding = None
    for event in events:
        if type(event) is not tuple or len(event) != 3:
            raise ValueError('invalid UART event')
        kind, when, pc = event
        if (type(when) is not int or not last < when <= tick or
                type(pc) is not int or not 0 <= pc <= 65535):
            raise ValueError('invalid UART event order')
        last = when
        if kind == 'tx':
            if when == 0 or outstanding is not None or not (
                pc == 0xdce1 or (mode == 'w2-return' and pc == 0xdcf7)
            ):
                raise ValueError('invalid UART transmission')
            outstanding = when
        elif kind == 'complete':
            if outstanding is None or delay is None or when != outstanding + delay:
                raise ValueError('invalid UART completion time')
            outstanding = None
        else:
            raise ValueError('invalid UART event kind')

    due = outstanding + delay if outstanding is not None and delay is not None else None
    if pending != due:
        raise ValueError('pending UART completion mismatch')
    if outstanding is not None and scon != 0x50:
        raise ValueError('outstanding UART transmission requires TI clear')
