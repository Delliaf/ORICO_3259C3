// Synthetic cross-model comparison. No silicon evidence.
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.Address;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;

public class PageCompare extends GhidraScript {
    Address addr(String s,int a) { return currentProgram.getAddressFactory().getAddressSpace(s).getAddress(a); }
    void step(EmulatorHelper e,int pc) throws Exception {
        e.writeRegister(e.getPCRegister(),pc);
        if (!e.step(monitor)) throw new Exception(e.getLastError());
    }
    int reg(EmulatorHelper e,String s) { return e.readRegister(s).intValue(); }
    public void run() throws Exception {
        int sfr=Integer.decode(getScriptArgs()[0]);
        String profile=String.format("8051:BE:16:JMS56x-W2-page%02X-hypothesis",sfr);
        if (!currentProgram.getLanguageID().toString().equals(profile)) throw new Exception("profile mismatch");
        for(int p=0;p<4;p++) {disassemble(addr("CODE",p));if(getInstructionAt(addr("CODE",p))==null)throw new Exception("decode failed");}
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        int n=0;
        try(PrintWriter out=new PrintWriter(Files.newBufferedWriter(Path.of(getScriptArgs()[1])))) {
            for(int page:new int[]{0,1,0x5a,0xff}) for(int offset=0;offset<256;offset++) for(int ri=0;ri<2;ri++) {
                int target=(page<<8)|offset, alt=((page^0x80)<<8)|offset;
                e.writeMemory(addr("SFR",sfr),new byte[]{(byte)page});
                e.writeRegister("R"+ri,offset);
                e.writeRegister("R"+(ri^1),offset^0x80);
                e.writeMemory(addr("EXTMEM",target),new byte[]{0x12});
                e.writeMemory(addr("EXTMEM",alt),new byte[]{0x56});
                e.writeRegister("ACC",0x34);
                step(e,2+ri);
                out.printf("%d,%d,%d,W,%d,%d,%d,%d,%d%n",page,offset,ri,e.getExecutionAddress().getOffset(),reg(e,"ACC"),reg(e,"R"+ri),e.readMemoryByte(addr("EXTMEM",target))&255,e.readMemoryByte(addr("EXTMEM",alt))&255);
                e.writeMemory(addr("EXTMEM",target),new byte[]{(byte)(offset^page)});
                step(e,ri);
                out.printf("%d,%d,%d,R,%d,%d,%d,%d,%d%n",page,offset,ri,e.getExecutionAddress().getOffset(),reg(e,"ACC"),reg(e,"R"+ri),e.readMemoryByte(addr("EXTMEM",target))&255,e.readMemoryByte(addr("EXTMEM",alt))&255);
                n+=2;
            }
        } finally {e.dispose();}
        println("ORICO_PAGE_COMPARE_PASS rows="+n);
    }
}
