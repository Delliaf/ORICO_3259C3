// Original event-scan call and immediate consumer. Full modeled architectural
// state and IRAM comparison against native core; no physical semantics.
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.*;
import java.util.*;
import java.nio.file.*;
import java.io.*;
import java.security.*;
public class EventCallerReplay extends GhidraScript {
    int checks=0;
    void need(boolean yes,String why)throws Exception{if(!yes)throw new Exception(why);checks++;}
    Address a(String s,int p){return currentProgram.getAddressFactory().getAddressSpace(s).getAddress(p);}
    int r(EmulatorHelper e,String s){return e.readRegister(s).intValue();}
    public void run()throws Exception{
        need(currentProgram.getLanguageID().toString().equals("8051:BE:16:JMS56x-W2-alu-experimental"),"profile");
        byte[] code=new byte[0xdf65];need(currentProgram.getMemory().getBytes(a("CODE",0),code)==code.length,"CODE read");
        need(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(code)).equals("2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54"),"baseline");
        need(HexFormat.of().formatHex(Arrays.copyOfRange(code,0x4500,0x450b)).equals("12c685904b08eff0bfff02"),"actual call consumer");
        String[] args=getScriptArgs();need(args.length==1,"output path");
        int cases=0,steps=0;
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        try(BufferedWriter out=Files.newBufferedWriter(Path.of(args[0]),StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE)){
            for(int bank=0;bank<4;bank++)for(int dps=0;dps<2;dps++)for(int mask=0;mask<16;mask++)for(int pattern=0;pattern<4;pattern++){
                monitor.checkCancelled();int seed=mask*13+pattern,first=4;
                byte[] ram=new byte[256];for(int i=0;i<256;i++)ram[i]=(byte)(i*17+seed);
                e.writeMemory(a("INTMEM",0),ram);
                byte[] x=new byte[4];
                for(int i=0;i<4;i++)if((mask&(1<<i))!=0){x[i]=(byte)(pattern==0?1:pattern==1?128:pattern==2?255:37+i*29);first=Math.min(first,i);}
                e.writeMemory(a("EXTMEM",0x4b00),x);e.writeMemory(a("EXTMEM",0x4b08),new byte[]{0x5a});
                e.writeRegister("ACC",seed);e.writeRegister("B",0x53);e.writeRegister("PSW",(seed&0xe6)|(bank*8));
                e.writeRegister("SP",0xa0);e.writeRegister("DPTR",0x1234);e.writeRegister("JM_DPTR1",0x7654);e.writeRegister("JM_DPSEL",dps);
                e.writeRegister(e.getPCRegister(),0x4500);
                int n=0,pc=0x4500;
                while(pc!=0x450b&&pc!=0x450d&&n<64){need(e.step(monitor),"step "+e.getLastError());n++;pc=(int)e.getExecutionAddress().getOffset();}
                int expected=first==4?255:first,result=e.readMemoryByte(a("EXTMEM",0x4b08))&255;
                need(pc==(first==4?0x450b:0x450d)&&result==expected,"caller result");
                need(r(e,"SP")==0xa0&&r(e,dps==0?"DPTR":"JM_DPTR1")==0x4b08,"frame/pointer");
                need(r(e,dps==0?"JM_DPTR1":"DPTR")== (dps==0?0x7654:0x1234),"inactive pointer");
                ram[bank*8+7]=(byte)expected;ram[0xa1]=3;ram[0xa2]=0x45;
                StringBuilder hex=new StringBuilder();
                for(int i=0;i<256;i++){
                    int actual=e.readMemoryByte(a("INTMEM",i))&255;need(actual==(ram[i]&255),"IRAM "+i);hex.append(String.format("%02X",actual));
                }
                for(int i=0;i<4;i++)need(e.readMemoryByte(a("EXTMEM",0x4b00+i))==x[i],"XDATA fixture");
                out.write(String.format("%d\t%d\t%d\t%d\t%04X\t%d\t%02X\t%02X\t%02X\t%02X\t%04X\t%04X\t%02X\t%02X\t%s\n",bank,dps,mask,pattern,pc,n,r(e,"ACC"),r(e,"B"),r(e,"PSW"),r(e,"SP"),r(e,"DPTR"),r(e,"JM_DPTR1"),r(e,"JM_DPSEL"),result,hex));
                cases++;steps+=n;
            }
        }finally{e.dispose();}
        println("EVENT_CALLER_GHIDRA_PASS cases="+cases+" steps="+steps+" checks="+checks);
    }
}
