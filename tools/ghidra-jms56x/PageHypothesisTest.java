// Tests the selected page hypothesis, not hardware. All inputs synthetic.
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.*;
public class PageHypothesisTest extends GhidraScript {
    int checks=0;
    void check(boolean b,String why) throws Exception { if(!b) throw new Exception(why); checks++; }
    Address addr(String s,long a) { return currentProgram.getAddressFactory().getAddressSpace(s).getAddress(a); }
    void step(EmulatorHelper e,int pc) throws Exception {
        e.writeRegister(e.getPCRegister(),pc);
        check(e.step(monitor),"step "+pc+" "+e.getLastError());
    }
    public void run() throws Exception {
        int pageSfr=Integer.decode(getScriptArgs()[0]);
        String expect=String.format("8051:BE:16:JMS56x-W2-page%02X-hypothesis",pageSfr);
        check(currentProgram.getLanguageID().toString().equals(expect),"wrong hypothesis");
        for(int p=0;p<4;p++) {disassemble(addr("CODE",p));check(getInstructionAt(addr("CODE",p))!=null,"missing instruction");}
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        try {
            for(int page:new int[]{0,1,0x5a,0xff}) for(int offset=0;offset<256;offset++) for(int ri=0;ri<2;ri++) {
                int target=(page<<8)|offset, alternative=((page^0x80)<<8)|offset;
                e.writeMemory(addr("SFR",pageSfr),new byte[]{(byte)page});
                e.writeRegister("R"+ri,offset);
                e.writeRegister("R"+(ri^1),offset^0x80);
                e.writeMemory(addr("EXTMEM",target),new byte[]{0x12});
                e.writeMemory(addr("EXTMEM",alternative),new byte[]{0x56});
                e.writeRegister("ACC",0x34);
                step(e,2+ri);
                check((e.readMemoryByte(addr("EXTMEM",target))&255)==0x34,"wrong store address");
                check((e.readMemoryByte(addr("EXTMEM",alternative))&255)==0x56,"other page modified");
                e.writeMemory(addr("EXTMEM",target),new byte[]{(byte)(offset^page)});
                step(e,ri);
                check(e.readRegister("ACC").intValue()==(offset^page),"wrong load address");
                check(e.readRegister("R"+ri).intValue()==offset,"Ri modified");
            }
        } finally {e.dispose();}
        println("MOVX_HYPOTHESIS_PASS checks="+checks);
    }
}
