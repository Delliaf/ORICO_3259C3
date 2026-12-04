// Synthetic tests for W2 candidate; never a hardware validation.
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
public class Jms56xTest extends GhidraScript {
    int checks = 0;
    Address code(long a) { return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(a); }
    Address xdata(long a) { return currentProgram.getAddressFactory().getAddressSpace("EXTMEM").getAddress(a); }
    void check(boolean b,String why) throws Exception { if(!b) throw new Exception(why); checks++; }
    void reg(EmulatorHelper e,String r,int expected) throws Exception {
        check(e.readRegister(r).intValue()==expected,r+" expected "+expected+" got "+e.readRegister(r));
    }
    void step(EmulatorHelper e,int pc) throws Exception {
        e.writeRegister(e.getPCRegister(),pc);
        check(e.step(monitor),"step "+Integer.toHexString(pc)+": "+e.getLastError());
    }
    void unknown(EmulatorHelper e,int pc) throws Exception {
        e.writeRegister(e.getPCRegister(),pc);
        check(!e.step(monitor),"expected opaque userop stop at "+Integer.toHexString(pc));
        String expected=pc<56?"jms_unknown_dps":pc<64?"jms_paged_movx_read":"jms_paged_movx_write";
        check(e.getLastError().contains(expected),"wrong stop: "+e.getLastError());
    }
    public void run() throws Exception {
        check(currentProgram.getLanguageID().toString().equals("8051:BE:16:JMS56x-W2-experimental"),"wrong profile");
        int[] sites={0,4,8,12,16,20,24,28,32,36,40,44,48,52,56,60,64,68};
        for(int p:sites) {
            disassemble(code(p));
            check(getInstructionAt(code(p))!=null,"missing instruction "+p);
        }
        for(int sel=0;sel<2;sel++) {
            EmulatorHelper e=new EmulatorHelper(currentProgram);
            try {
                e.writeRegister("DPTR",0x1234);
                e.writeRegister("JM_DPTR1",0x5678);
                e.writeRegister("JM_DPSEL",sel);
                e.writeRegister("ACC",0x42);
                step(e,0);
                reg(e,"DPTR",sel==0?0xabcd:0x1234);
                reg(e,"JM_DPTR1",sel==1?0xabcd:0x5678);
                step(e,4);
                reg(e,"DPTR",sel==0?0xabce:0x1234);
                reg(e,"JM_DPTR1",sel==1?0xabce:0x5678);
                e.writeMemory(xdata(0xabce),new byte[]{0x11});
                e.writeMemory(xdata(sel==0?0x5678:0x1234),new byte[]{0x33});
                step(e,8);
                check((e.readMemoryByte(xdata(0xabce))&255)==0x42,"selected store");
                check((e.readMemoryByte(xdata(sel==0?0x5678:0x1234))&255)==0x33,"inactive store");
                e.writeMemory(xdata(0xabce),new byte[]{0x55});
                step(e,12);
                reg(e,"ACC",0x55);
                e.writeRegister("DPTR",sel==0?0x80:0x90);
                e.writeRegister("JM_DPTR1",sel==1?0x80:0x90);
                e.writeRegister("ACC",1);
                step(e,16);
                reg(e,"ACC",0x6a);
                e.writeRegister("ACC",1);
                step(e,20);
                check(e.getExecutionAddress().equals(code(0x81)),"selected jump");
                e.writeRegister("DPTR",0xffff);
                e.writeRegister("JM_DPTR1",0xffff);
                step(e,4);
                reg(e,"DPTR",sel==0?0:0xffff);
                reg(e,"JM_DPTR1",sel==1?0:0xffff);
                step(e,24); step(e,28); step(e,32); step(e,36);
                reg(e,"DPTR",0x2211); reg(e,"JM_DPTR1",0x4433);
                step(e,40);
                reg(e,"JM_DPTR1",0x1133);
                step(e,44);
                reg(e,"JM_DPSEL",1);
                step(e,48);
                reg(e,"ACC",0x33);
                step(e,52);
                reg(e,"DPTR",0x3311);
            } finally {e.dispose();}
        }
        for(int selector:new int[]{0,1,2,255}) for(int pc:new int[]{0,4,8,12,16,20,56,60,64,68}) {
            if(selector<2 && pc<56) continue;
            EmulatorHelper e=new EmulatorHelper(currentProgram);
            try {
                e.writeRegister("DPTR",0x1234); e.writeRegister("JM_DPTR1",0x5678);
                e.writeRegister("JM_DPSEL",selector); e.writeRegister("ACC",0x42);
                unknown(e,pc);
                reg(e,"DPTR",0x1234); reg(e,"JM_DPTR1",0x5678); reg(e,"ACC",0x42);
            } finally {e.dispose();}
        }
        Address fentry=code(0xa0);
        disassemble(fentry);
        Function f=getFunctionAt(fentry);
        if(f==null) f=createFunction(fentry,"jms_synthetic_copy");
        check(f!=null,"missing decompile function");
        DecompInterface dc=new DecompInterface();
        try {
            check(dc.openProgram(currentProgram),"decompiler open");
            var result=dc.decompileFunction(f,30,monitor);
            check(result.decompileCompleted(),"decompiler: "+result.getErrorMessage());
            String c=result.getDecompiledFunction().getC();
            println("JMS56X_C\n"+c);
            check(c.contains("uEXTMEM1234 = 0x11") && c.contains("uEXTMEM5678 = 0x22"),"expected both distinct XDATA writes in C");
        } finally {dc.dispose();}
        println("JMS56X_PASS checks="+checks);
    }
}
