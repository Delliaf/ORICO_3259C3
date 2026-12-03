// Original W2 DADF producer then separately admitted actual 7CD0/5AE6
// computed callback to C746 -> LCALL 70A1 software status branch.
// Manual scheduler PC/SP admission is NOT actual reset/IRQ/USB behavior.
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.*;
import java.util.*;
import java.security.*;
import java.nio.file.*;
import java.io.*;

public class OriginalW2DispatchStatusReplay extends GhidraScript {
    Address at(String space,int addr){
        return currentProgram.getAddressFactory().getAddressSpace(space).getAddress(addr);
    }
    void must(boolean ok,String msg) throws Exception {
        if(!ok)throw new Exception("W2_DISPATCH_STATUS_GHIDRA_FAIL "+msg);
    }
    int reg(EmulatorHelper e,String s){return e.readRegister(s).intValue();}
    int mem(EmulatorHelper e,String s,int addr){return e.readMemoryByte(at(s,addr))&255;}
    void put(EmulatorHelper e,String s,int addr,int val) {
        e.writeMemory(at(s,addr),new byte[]{(byte)val});
    }
    int parity(int a){return Integer.bitCount(a)&1;}
    public void run() throws Exception {
        must(currentProgram.getLanguageID().toString().equals("8051:BE:16:JMS56x-W2-alu-experimental"),"wrong original profile");
        byte[] code=new byte[0xdf65];
        must(currentProgram.getMemory().getBytes(at("CODE",0),code)==code.length,"original CODE size");
        must(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(code)).equals(
          "2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54"),"original CODE pin");
        must(HexFormat.of().formatHex(Arrays.copyOfRange(code,0xdadf,0xdaec)).equals("907e20745af07568c775694622"),"DADF original source");
        must(HexFormat.of().formatHex(Arrays.copyOfRange(code,0x7cd0,0x7cdd)).equals("856866856967aa66a967125ae6"),"7CD0 original callback");
        must(HexFormat.of().formatHex(Arrays.copyOfRange(code,0x5ae6,0x5aec)).equals("8a838982e473"),"5AE6 original JMP");
        String[] argv=getScriptArgs();
        must(argv.length==1||(argv.length==2&&argv[1].equals("--bad-oracle")),"usage");
        boolean bad=argv.length==2;
        int cases=0,steps=0,dispatchHits=0;
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        try(BufferedWriter out=Files.newBufferedWriter(Path.of(argv[0]),StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE)){
            for(int status=0;status<2;status++)
            for(int bank=0;bank<4;bank++)
            for(int bits=0;bits<8;bits++)
            for(int mode=0;mode<2;mode++){
                monitor.checkCancelled();
                int a=(19+17*bits+13*mode+7*bank)&255;
                int b=0x53^mode;
                int psw=(a&0xe0)|(bank<<3)|parity(a);
                byte[] ram=new byte[256];
                for(int i=0;i<256;i++)ram[i]=(byte)(i*17+a);
                ram[0x20]&=(byte)~1;
                ram[0x2e]|=4;
                ram[0xa1]=0x65;ram[0xa2]=(byte)0xdf;
                byte[] expected=ram.clone();
                expected[0x68]=(byte)0xc7;expected[0x69]=0x46;
                expected[0x66]=(byte)0xc7;expected[0x67]=0x46;
                expected[bank*8+2]=(byte)0xc7;expected[bank*8+1]=0x46;
                expected[0xa3]=(byte)0xdd;expected[0xa4]=0x7c;
                expected[0xa5]=0x6b;expected[0xa6]=(byte)0xc7;
                if(status==1){expected[0x2e]&=(byte)~4;expected[bank*8+7]=0x4c;}
                if(bad&&status==0&&bank==0&&bits==0&&mode==0)expected[0x68]^=1;
                e.writeMemory(at("INTMEM",0),ram);
                put(e,"EXTMEM",0x000f,status);
                put(e,"EXTMEM",0x7e20,a^0x2a);
                put(e,"EXTMEM",0x000e,0x6a);
                put(e,"EXTMEM",0x0010,0xa6);
                e.writeRegister("ACC",a);
                e.writeRegister("B",b);
                e.writeRegister("PSW",psw);
                e.writeRegister("SP",0xa2);
                e.writeRegister("DPTR",0x1234);
                e.writeRegister("JM_DPTR1",0x7654);
                e.writeRegister("JM_DPSEL",0);
                e.writeRegister(e.getPCRegister(),0xdadf);
                int n=0,sourceSteps=0,nr=0,nw=0,r000f=0,r7e20=0,w000f=0,w7e20=0;
                while((int)e.getExecutionAddress().getOffset()!=0xdf65 && n<20){
                    int pc=(int)e.getExecutionAddress().getOffset();
                    if(pc==0xdae4){nw++;w7e20++;}
                    must(e.step(monitor),"original source step "+String.format("%04X",pc)+" "+e.getLastError());
                    n++;
                }
                must((int)e.getExecutionAddress().getOffset()==0xdf65 && n==6,"original DADF return");
                must(mem(e,"INTMEM",0x68)==0xc7 && mem(e,"INTMEM",0x69)==0x46
                  && mem(e,"EXTMEM",0x7e20)==0x5a,"original DADF produced pointer and 7e20");
                must(reg(e,"SP")==0xa0,"original initial DADF return SP");
                sourceSteps=n;
                // The only host-injected scheduler action in this test:
                // reset PC to original 7CD0 and restore a synthetic outer SP.
                e.writeRegister("SP",0xa2);
                e.writeRegister(e.getPCRegister(),0x7cd0);
                int endpoint=status==1?0xdcd9:0x7cdd,callbackSeen=0,computedSeen=0;
                while((int)e.getExecutionAddress().getOffset()!=endpoint && n<70){
                    int pc=(int)e.getExecutionAddress().getOffset();
                    if(pc==0x5aeb)computedSeen++;
                    if(pc==0xc746)callbackSeen++;
                    if(pc==0xc749){nr++;r7e20++;}
                    if(pc==0x712f||pc==0x7147||pc==0x7158){nr++;r000f++;}
                    if(pc==0x714d){nw++;w000f++;}
                    must(e.step(monitor),"computed dispatch/status step "+String.format("%04X",pc)+" "+e.getLastError());
                    n++;
                }
                int pc=(int)e.getExecutionAddress().getOffset();
                must(pc==endpoint && computedSeen==1 && callbackSeen==1,"original computed callback and target");
                must(mem(e,"EXTMEM",0x7e20)==0x5a&&mem(e,"EXTMEM",0x000f)==status,"original software XDATA retained");
                must(w7e20==1&&r7e20==1&&r000f==(status!=0?2:3)&&w000f==(status!=0?1:0),"XDATA op provenance");
                for(int i=0;i<256;i++)
                    must(mem(e,"INTMEM",i)==(expected[i]&255),"full 256B original IRAM "+String.format("%02X",i));
                must(reg(e,"ACC")==status&&reg(e,"B")==b,"ACC/B original");
                must(reg(e,"PSW")==((psw&~1)|parity(status)),"PSW bank/parity");
                must(reg(e,"SP")==(status!=0?0xa6:0xa2),"nested LCALL stacks and returns");
                must(reg(e,"DPTR")==0x000f&&reg(e,"JM_DPTR1")==0x7654&&reg(e,"JM_DPSEL")==0,"DPTR/DPS original");
                StringBuilder hex=new StringBuilder(512);
                for(int i=0;i<256;i++)hex.append(String.format("%02X",mem(e,"INTMEM",i)));
                out.write(String.format("%d\t%d\t%d\t%d\t%d\t%d\t%04X\t%02X\t%02X\t%02X\t%02X\t%04X\t%04X\t%02X\t%d\t%d\t%d\t%d\t%d\t%d\t%02X\t%02X\t%s\n",
                          status,bank,bits,mode,n,sourceSteps,pc,
                          reg(e,"ACC"),reg(e,"B"),reg(e,"PSW"),reg(e,"SP"),
                          reg(e,"DPTR"),reg(e,"JM_DPTR1"),reg(e,"JM_DPSEL"),
                          nr,nw,r000f,r7e20,w000f,w7e20,
                          mem(e,"EXTMEM",0x000f),mem(e,"EXTMEM",0x7e20),hex.toString()));
                cases++;steps+=n;dispatchHits+=computedSeen;
            }
        }finally{e.dispose();}
        println("ORIGINAL_W2_DISPATCH_STATUS_GHIDRA_PASS cases="+cases+" steps="+steps+" sources="+cases+" computed="+dispatchHits);
    }
}
