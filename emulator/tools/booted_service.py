"""Service requests after continuous original W1 logical reset-to-loop.

W2 still uses the separate previous bounded IRQ fixture, not a joined
physical reset. Original W1 stack, ring, configuration and RAM are retained.
"""
from dataclasses import replace
from emulator.tools.startup import W1Boot,BootObservations,LOOP
from emulator.tools.main_loop_service import MainLoopService,regions_for,ROUTES
from emulator.storage.main_loop import ROOT,SERVICE,TASK_NODES
from emulator.storage.service_queue import ring,word
from emulator.storage.completion import F7_COMPLETION,FD_COMPLETION
from emulator.storage.taskfile import F7
from emulator.tools.taskfile_probe import setup
from emulator.memory.code_map import CodeMap

BACKGROUND=0xec1a
BACKGROUND_CALLBACK=0xad44

class BootedService(MainLoopService):
    def __init__(self,raw,obs,route,bank,*,b9_observation=None,media_pair=None):
        if route not in ROUTES or type(bank) is not int or bank not in (0,1):
            raise ValueError('explicit route and W2 bank required')
        if b9_observation is not None and (type(b9_observation) is not int or not 0<=b9_observation<=255):
            raise ValueError('explicit B9 observation required')
        self.route=route;copy,response,node,scratch,off,pending,_=route
        self.pool=(ROOT,SERVICE,node,BACKGROUND)
        self.idle_nodes=(ROOT,BACKGROUND);self.extra_callbacks=((BACKGROUND,BACKGROUND_CALLBACK),)
        self.completion=F7_COMPLETION if copy==F7 else FD_COMPLETION
        self.entry,self.deferred=(0xa51c,0x6f4b) if copy==F7 else (0xa340,0x74dc)
        self.boot=W1Boot(raw,obs,extra_regions=tuple(regions_for(route)),service_route=route)
        self.cpu=self.boot.cpu;self.bus=self.boot.bus
        try:
            self.boot_result=self.boot.run()
            if self.boot_result['stop']!='breakpoint' or self.cpu.pc!=LOOP:
                raise RuntimeError(f'logical startup did not reach main loop: {self.boot_result}')
            self.stack_base=self.cpu.state()['sfr'][1]
            if self.stack_base!=0x5f or ring(self.cpu,self.pool)!=self.idle_nodes:
                raise RuntimeError('original boot ring/stack mismatch')
            if word(self.bus,SERVICE)!=0xabf1 or word(self.bus,node)!=TASK_NODES[node]:
                raise RuntimeError('original task initialization mismatch')
            self.lab,a,b=setup(CodeMap.image_view(self.boot.image,bank,2),media_pair)
        except Exception:
            self.boot.close();raise
        self.media=(a,b)
        self.phase='idle';self.pending=None;self.commands=0;self.events=[]
        if b9_observation is not None:
            st=self.cpu.snapshot();regs=bytearray(st.sfr);old=regs[0x39];regs[0x39]=b9_observation
            self.cpu.restore(replace(st,sfr=bytes(regs)))
            self.events.append(('external-b9',old,b9_observation))
