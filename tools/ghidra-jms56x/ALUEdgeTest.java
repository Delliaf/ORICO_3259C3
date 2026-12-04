// Targeted corner cases for the corrected execution profile.
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.*;
public class ALUEdgeTest extends GhidraScript {
    int checks=0;
    Address a(String s,int p){return currentProgram.getAddressFactory().getAddressSpace(s).getAddress(p);}
    int r(EmulatorHelper e,String s){return e.readRegister(s).intValue();}
    void set(EmulatorHelper e,String s,int x){e.writeRegister(s,x);}
    void check(boolean b,String why)throws Exception{if(!b)throw new Exception(why);checks++;}
    void step(EmulatorHelper e,int pc,int next)throws Exception{
        e.writeRegister(e.getPCRegister(),pc);check(e.step(monitor),"step "+pc+" "+e.getLastError());
        check(e.getExecutionAddress().equals(a("CODE",next)),"next PC");
    }
    public void run()throws Exception{
        check(currentProgram.getLanguageID().toString().contains("-alu-experimental"),"wrong profile");
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        try{
            for(int sp:new int[]{0,1,0x7f,0x80,0xff})for(int v=0;v<256;v++){
                set(e,"SP",sp);e.writeMemory(a("INTMEM",sp),new byte[]{(byte)v});
                step(e,0,2);check(r(e,"SP")==v,"POP SP must write popped byte after decrement");
            }
            for(int cy=0;cy<2;cy++)for(int acc=0;acc<256;acc++){
                set(e,"PSW",(cy<<7)|(Integer.bitCount(acc)&1));set(e,"ACC",acc);
                step(e,2,4);check((r(e,"PSW")>>7)==cy,"MOV C,C");
                step(e,4,6);check((r(e,"PSW")>>7)==cy,"MOV bit D7,C");
            }
            for(int acc=0;acc<256;acc++){
                set(e,"ACC",acc);set(e,"PSW",0x80);
                step(e,6,9);check(r(e,"PSW")== (8|(Integer.bitCount(acc)&1)),"MOV PSW immediate parity");
            }
            set(e,"ACC",0x35);set(e,"B",0);set(e,"PSW",0x80);
            e.writeRegister(e.getPCRegister(),9);
            check(!e.step(monitor)&&e.getLastError().contains("jms_divzero"),"DIV zero must stop");
            check(r(e,"ACC")==0x35&&r(e,"B")==0&&r(e,"PSW")==0x80,"DIV zero changed state");
        }finally{e.dispose();}
        println("ALU_EDGE_PASS checks="+checks);
    }
}
