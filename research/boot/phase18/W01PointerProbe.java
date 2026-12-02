// W01: bounded original W2 helper probe, private local fragment only.
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.PcodeOp;
import java.security.MessageDigest;
import java.util.HexFormat;
public class W01PointerProbe extends GhidraScript {
    int checks=0,steps=0;
    Address at(int p){return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(p);}
    Address xd(int p){return currentProgram.getAddressFactory().getAddressSpace("EXTMEM").getAddress(p);}
    void check(boolean yes,String why)throws Exception{if(!yes)throw new Exception(why);checks++;}
    int reg(EmulatorHelper e,String s){return e.readRegister(s).intValue();}
    public void run()throws Exception{
        check(currentProgram.getLanguageID().toString().equals("8051:BE:16:JMS56x-W2-experimental"),"strict profile");
        byte[] raw=new byte[0x5a32-0x59f7];
        check(currentProgram.getMemory().getBytes(at(0x59f7),raw)==raw.length,"fragment size");
        check(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(raw)).equals("9b30c8d981241f799c513d0529a29ec380482d634bee87090c265125a9407ee0"),"fragment SHA");
        for(int p:new int[]{0x59f7,0x5a10})disassemble(at(p));
        for(int p:new int[]{0x5a07,0x5a30}){
            Instruction i=getInstructionAt(at(p));
            check(i!=null,"missing instruction");
            boolean userop=false;
            for(PcodeOp op:i.getPcode())if(op.getOpcode()==PcodeOp.CALLOTHER)userop=true;
            check(userop,"missing opaque userop");
        }
        for(boolean write:new boolean[]{false,true})for(int kind:new int[]{1,0xfe})for(int low:new int[]{0x34,0xf9})for(int off:new int[]{0,0x10}){
            EmulatorHelper e=new EmulatorHelper(currentProgram);
            try{
                e.writeRegister("R1",low);e.writeRegister("R2",0x12);e.writeRegister("R3",kind);
                e.writeRegister("DPTR",off);e.writeRegister("JM_DPSEL",0);e.writeRegister("ACC",0x6a);
                int address=0x1200+low+(write?off:0);
                e.writeMemory(xd(address),new byte[]{0x55});
                e.writeRegister(e.getPCRegister(),write?0x5a10:0x59f7);
                int stop=kind==1?(write?0x5a20:0x59ff):(write?0x5a30:0x5a07);
                for(int j=0;e.getExecutionAddress().getOffset()!=stop&&j<24;j++){
                    check(e.step(monitor),"step failed: "+e.getLastError());steps++;
                }
                check(e.getExecutionAddress().getOffset()==stop,"wrong branch");
                check(reg(e,"R3")==kind,"R3 changed");
                if(kind==1){
                    if(write)check((e.readMemoryByte(xd(address))&255)==0x6a,"XDATA write");
                    else check(reg(e,"ACC")==0x55,"XDATA read");
                }else{
                    check(reg(e,write?"R0":"R1")==((low+(write?off:0))&255),"paged low");
                    if(write)check(reg(e,"ACC")==0x6a,"store value");
                    check(!e.step(monitor),"unknown page did not trap");
                    check(e.getLastError().contains(write?"jms_paged_movx_write":"jms_paged_movx_read"),"wrong trap");
                    check((e.readMemoryByte(xd(address))&255)==0x55,"strict trap changed XDATA");
                }
            }finally{e.dispose();}
        }
        int decompiled=0;
        DecompInterface dc=new DecompInterface();
        try{
            if(dc.openProgram(currentProgram))for(int p:new int[]{0x59f7,0x5a10}){
                Function f=getFunctionAt(at(p));if(f==null)f=createFunction(at(p),"w01_probe_"+Integer.toHexString(p));
                if(f!=null&&dc.decompileFunction(f,30,monitor).decompileCompleted())decompiled++;
            }
        }finally{dc.dispose();}
        println("W01_POINTER_PASS cases=16 checks="+checks+" steps="+steps+" decompiled="+decompiled);
    }
}
