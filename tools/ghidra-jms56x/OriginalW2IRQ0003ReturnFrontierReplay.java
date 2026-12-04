// Original W2 vector0003 to 976A, two synthetic zero XDATA status reads,
// original 97CE five POP epilogue, stop BEFORE unqualified 97D8 RETI.
// A real IRQ active context is not present in manually selected PC fixtures.
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.*;
import java.util.*;
import java.security.*;
import java.nio.file.*;
import java.io.*;

public class OriginalW2IRQ0003ReturnFrontierReplay extends GhidraScript {
    Address at(String space,int a){return currentProgram.getAddressFactory().getAddressSpace(space).getAddress(a);}
    void must(boolean ok,String msg) throws Exception {
        if(!ok)throw new Exception("W2_IRQ0003_FRONTIER_GHIDRA_FAIL "+msg);
    }
    int reg(EmulatorHelper e,String s){return e.readRegister(s).intValue();}
    int mem(EmulatorHelper e,String s,int a){return e.readMemoryByte(at(s,a))&255;}
    void put(EmulatorHelper e,String s,int a,int v){e.writeMemory(at(s,a),new byte[]{(byte)v});}
    int parity(int a){return Integer.bitCount(a)&1;}
    public void run() throws Exception {
        must(currentProgram.getLanguageID().toString().equals("8051:BE:16:JMS56x-W2-alu-experimental"),"wrong original profile");
        byte[] code=new byte[0xdf65];
        must(currentProgram.getMemory().getBytes(at("CODE",0),code)==code.length,"original CODE size");
        must(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(code)).equals(
          "2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54"),"original CODE pin");
        must(HexFormat.of().formatHex(Arrays.copyOfRange(code,0x0003,0x0006)).equals("02976a"),"actual original vector");
        must(HexFormat.of().formatHex(Arrays.copyOfRange(code,0x97ce,0x97d9)).equals(
          "d0d0d082d083d0f0d0e032"),"original five POP and NOT executed RETI");
        String[] argv=getScriptArgs();
        must(argv.length==1||(argv.length==2&&argv[1].equals("--bad-oracle")),"usage");
        boolean bad=argv.length==2;
        int cases=0,steps=0,clobbered=0;
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        try(BufferedWriter out=Files.newBufferedWriter(Path.of(argv[0]),StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE)){
            for(int bank=0;bank<4;bank++)
            for(int dps=0;dps<2;dps++)
            for(int bg=0;bg<2;bg++)
            for(int mask=0;mask<4;mask++){
                monitor.checkCancelled();
                int a=(13+41*mask+19*bg+7*bank+3*dps)&255;
                int b=0x53^bg;
                int psw=(a&0xe0)|(bank<<3)|parity(a);
                byte[] ram=new byte[256];
                for(int i=0;i<256;i++)ram[i]=(byte)(i*17+a);
                ram[0x2e]|=4;
                ram[0xa1]=0x65;ram[0xa2]=(byte)0xdf;
                byte[] expected=ram.clone();
                expected[0xa3]=(byte)a;expected[0xa4]=(byte)b;
                expected[0xa5]=0x12;expected[0xa6]=0x34;expected[0xa7]=(byte)psw;
                expected[0x32]=0;expected[0x33]=0;
                if(bad&&bank==0&&dps==0&&bg==0&&mask==0)expected[0xa5]^=1;
                e.writeMemory(at("INTMEM",0),ram);
                put(e,"EXTMEM",0x000e,0);
                put(e,"EXTMEM",0x000f,0);
                put(e,"EXTMEM",0x000d,0x6a);
                put(e,"EXTMEM",0x0010,0xa6);
                e.writeRegister("ACC",a);
                e.writeRegister("B",b);
                e.writeRegister("PSW",psw);
                e.writeRegister("SP",0xa2);
                e.writeRegister("DPTR",0x1234);
                e.writeRegister("JM_DPTR1",0x7654);
                e.writeRegister("JM_DPSEL",dps);
                e.writeRegister(e.getPCRegister(),0x0003);
                int n=0,r000e=0,r000f=0,prologue=0,epilogue=0,reti=0;
                while((int)e.getExecutionAddress().getOffset()!=0x97d8&&n<60){
                    int pc=(int)e.getExecutionAddress().getOffset();
                    if(pc==0x976a)prologue++;
                    if(pc==0x97ce)epilogue++;
                    if(pc==0x97d8)reti++;
                    if(pc==0x977a)r000e++;
                    if(pc==0x977e)r000f++;
                    must(e.step(monitor),"original P-code step "+String.format("%04X",pc)+" "+e.getLastError());
                    n++;
                }
                int pc=(int)e.getExecutionAddress().getOffset();
                must(pc==0x97d8 && prologue==1&&epilogue==1&&reti==0&&r000e==1&&r000f==1,"original IRQ vector and epilogue frontier");
                for(int i=0;i<256;i++)must(mem(e,"INTMEM",i)==(expected[i]&255),"full original IRAM "+String.format("%02X",i));
                must(reg(e,"ACC")==a&&reg(e,"B")==b&&reg(e,"PSW")==psw&&reg(e,"SP")==0xa2,"original ACC/B/PSW restored and SP before RETI");
                must(reg(e,"DPTR")==0x1234,"original DPTR0 restored by POP");
                must(reg(e,"JM_DPTR1")==(dps!=0?0x000f:0x7654),"original DPTR1 changed only when Dps1");
                must(reg(e,"JM_DPSEL")==dps,"DPS original");
                must(mem(e,"EXTMEM",0x000e)==0&&mem(e,"EXTMEM",0x000f)==0,"status values");
                must(mem(e,"EXTMEM",0x000d)==0x6a&&mem(e,"EXTMEM",0x0010)==0xa6,"XDATA neighbors");
                StringBuilder hex=new StringBuilder(512);
                for(int i=0;i<256;i++)hex.append(String.format("%02X",mem(e,"INTMEM",i)));
                out.write(String.format("%d\t%d\t%d\t%d\t%d\t%04X\t%02X\t%02X\t%02X\t%02X\t%04X\t%04X\t%02X\t%d\t%d\t%d\t%d\t%s\n",
                          bank,dps,bg,mask,n,pc,
                          reg(e,"ACC"),reg(e,"B"),reg(e,"PSW"),reg(e,"SP"),
                          reg(e,"DPTR"),reg(e,"JM_DPTR1"),reg(e,"JM_DPSEL"),
                          2,prologue,epilogue,reti,hex.toString()));
                cases++;steps+=n;clobbered+=(dps!=0?1:0);
            }
        }finally{e.dispose();}
        println("ORIGINAL_W2_IRQ0003_RETI_FRONTIER_GHIDRA_PASS cases="+cases+" steps="+steps+
                " halted_before_RETI="+cases+" dps1_DPTR1_clobbered="+clobbered);
    }
}
