// Synthetic regression of direct SP alias and implicit stack semantics.
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.*;
public class SPAliasTest extends GhidraScript {
    int checks=0;
    Address a(String s,int p){return currentProgram.getAddressFactory().getAddressSpace(s).getAddress(p);}
    void check(boolean b,String why)throws Exception{if(!b)throw new Exception(why);checks++;}
    int reg(EmulatorHelper e,String s){return e.readRegister(s).intValue();}
    int mem(EmulatorHelper e,int p){return e.readMemoryByte(a("INTMEM",p))&255;}
    void step(EmulatorHelper e,int pc,int next)throws Exception{
        e.writeRegister(e.getPCRegister(),pc);
        check(e.step(monitor),"step "+pc+" "+e.getLastError());
        check(e.getExecutionAddress().equals(a("CODE",next)),"next PC "+pc);
    }
    public void run()throws Exception{
        check(currentProgram.getLanguageID().toString().contains("-SP-experimental"),"wrong profile");
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        try{
            e.writeRegister("SP",0x9a);e.writeRegister("ACC",0);e.writeRegister("PSW",0);
            step(e,0,3);check(reg(e,"SP")==0x40,"MOV SP immediate");
            step(e,3,5);check(reg(e,"ACC")==0x40,"MOV A,SP");
            step(e,5,8);check(mem(e,0x20)==0x40,"MOV direct,SP");
            step(e,8,11);check(reg(e,"SP")==0x50,"SP second immediate");
            step(e,11,14);check(reg(e,"SP")==0x40,"MOV SP,direct");
            step(e,14,16);check(reg(e,"SP")==0x41&&mem(e,0x41)==0x40,"PUSH ACC");
            step(e,16,18);check(reg(e,"SP")==0x40&&mem(e,0x21)==0x40,"POP direct");
            step(e,18,32);check(reg(e,"SP")==0x42&&mem(e,0x41)==21&&mem(e,0x42)==0,"LCALL return");
            step(e,32,21);check(reg(e,"SP")==0x40,"RET restores SP");
            e.writeRegister(e.getPCRegister(),21);
            check(!e.step(monitor)&&e.getLastError().contains("jms_paged_movx_read"),"unknown MOVX must stop");
        }finally{e.dispose();}
        println("SP_ALIAS_PASS checks="+checks);
    }
}
