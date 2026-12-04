// Original W2 AAEC & AAF6: original R6:R7->DPH/DPL and MOVX fill loops.
// Independently execute pinned original Ghidra12.2 P-code. Original source
// registers and dual-DPTR handling; initial DPS=0/1 purely synthetic.
// Original CODE immutable; no physical XDATA device or actual IRQ.
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.*;
import java.util.*;
import java.security.*;
import java.nio.file.*;
import java.io.*;

public class OriginalW2AAECAAF6RegisterDPTRReplay extends GhidraScript {
    static final int[] COUNTS={1,2,4,8};
    Address at(String space,int a){return currentProgram.getAddressFactory().getAddressSpace(space).getAddress(a);}
    void must(boolean ok,String msg) throws Exception {
        if(!ok)throw new Exception("W2_REGDPTR_GHIDRA_FAIL "+msg);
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
        must(HexFormat.of().formatHex(Arrays.copyOfRange(code,0xaaec,0xaaf6)).equals(
          "8e838f82e4f0a3ddfc22"),"original AAEC zero-fill");
        must(HexFormat.of().formatHex(Arrays.copyOfRange(code,0xaaf6,0xab00)).equals(
          "8e838f82edf0a3dbfc22"),"original AAF6 byte-fill");
        String[] argv=getScriptArgs();
        must(argv.length==1||(argv.length==2&&argv[1].equals("--bad-oracle")),"usage");
        boolean bad=argv.length==2;
        int cases=0,steps=0,selected1=0,selected0=0;
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        try(BufferedWriter out=Files.newBufferedWriter(Path.of(argv[0]),StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE)){
            for(int root=0;root<2;root++)
            for(int bank=0;bank<4;bank++)
            for(int dps=0;dps<2;dps++)
            for(int ci=0;ci<4;ci++)
            for(int bg=0;bg<2;bg++)
            for(int ea=0;ea<2;ea++){
                monitor.checkCancelled();
                int count=COUNTS[ci],ptr=0x3430+bg*0x20,ptr1=0x3510+bg*0x20;
                int selected=dps!=0?ptr1:ptr;
                int a=(19+17*ci+13*bg+7*bank+3*dps)&255;
                int b=0x5c^bg;
                int psw=(a&0xe0)|(bank<<3)|parity(a);
                int fill=(0x39+17*ci+9*ea+bg)&255;
                int finalA=root==0?0:fill;
                int finalPSW=(psw&0xfe)|parity(finalA);
                byte[] xdata=new byte[0x200];
                for(int i=0;i<0x200;i++)xdata[i]=(byte)(i*13+0x71);
                byte[] expectedX=xdata.clone();
                for(int i=0;i<count;i++)expectedX[selected+i-0x3400]=(byte)finalA;
                if(bad&&root==0&&bank==0&&dps==0&&ci==0&&bg==0&&ea==0)
                    expectedX[selected-0x3400]^=1;
                byte[] ram=new byte[256];
                for(int i=0;i<256;i++)ram[i]=(byte)(i*11+a);
                ram[0xa1]=0x65;ram[0xa2]=(byte)0xdf;
                int bo=bank*8;
                ram[bo+3]=(byte)(root==0?0x2a:count);
                ram[bo+5]=(byte)(root==0?count:fill);
                ram[bo+6]=(byte)(ptr>>8);
                ram[bo+7]=(byte)ptr;
                byte[] expected=ram.clone();
                expected[bo+(root==0?5:3)]=0;
                e.writeMemory(at("INTMEM",0),ram);
                e.writeMemory(at("EXTMEM",0x3400),xdata);
                e.writeRegister("ACC",a);
                e.writeRegister("B",b);
                e.writeRegister("PSW",psw);
                e.writeRegister("SP",0xa2);
                e.writeRegister("DPTR",0x1244);
                e.writeRegister("JM_DPTR1",ptr1);
                e.writeRegister("JM_DPSEL",dps);
                put(e,"SFR",0xa8,ea!=0?0x84:0x04);
                e.writeRegister(e.getPCRegister(),root==0?0xaaec:0xaaf6);
                int n=0,write=0,loops=0;
                while((int)e.getExecutionAddress().getOffset()!=0xdf65&&n<60){
                    int pc=(int)e.getExecutionAddress().getOffset();
                    if(pc==(root==0?0xaaf1:0xaafb))write++;
                    if(pc==(root==0?0xaaf3:0xaafd))loops++;
                    must(e.step(monitor),"original P-code step "+String.format("%04X",pc)+" "+e.getLastError());
                    n++;
                }
                must((int)e.getExecutionAddress().getOffset()==0xdf65&&n==4+3*count&&write==count&&loops==count,
                     "original register-derived DPTR loop and RET");
                for(int i=0;i<0x200;i++)
                    must(mem(e,"EXTMEM",0x3400+i)==(expectedX[i]&255),"full synthetic XDATA buffer copied "+i);
                for(int i=0;i<256;i++)
                    must(mem(e,"INTMEM",i)==(expected[i]&255),"all original IRAM "+i);
                must(reg(e,"ACC")==finalA&&reg(e,"B")==b,"ACC/B original");
                must(reg(e,"PSW")==finalPSW&&reg(e,"SP")==0xa0,"PSW ACC parity and RET stack");
                must(reg(e,"DPTR")==(dps!=0?ptr:ptr+count),"original R6:R7 -> DPTR0 direct SFR and selected pointer increment");
                must(reg(e,"JM_DPTR1")==(dps!=0?ptr1+count:ptr1),"original selected DPTR1 under synthetic DPS1");
                must(reg(e,"JM_DPSEL")==dps&&mem(e,"SFR",0xa8)==(ea!=0?0x84:0x04),
                     "original DPS and IE untouched");
                StringBuilder hex=new StringBuilder(512);
                for(int i=0;i<256;i++)hex.append(String.format("%02X",mem(e,"INTMEM",i)));
                out.write(String.format("%d\t%d\t%d\t%d\t%d\t%d\t%d\t%04X\t%02X\t%02X\t%02X\t%02X\t%04X\t%04X\t%02X\t%02X\t%d\t%d\t%d\t%s\n",
                          root,bank,dps,ci,bg,ea,n,(int)e.getExecutionAddress().getOffset(),
                          reg(e,"ACC"),reg(e,"B"),reg(e,"PSW"),reg(e,"SP"),
                          reg(e,"DPTR"),reg(e,"JM_DPTR1"),reg(e,"JM_DPSEL"),mem(e,"SFR",0xa8),
                          write,write,loops,hex.toString()));
                cases++;steps+=n;
                if(dps!=0)selected1+=count;else selected0+=count;
            }
        }finally{e.dispose();}
        println("ORIGINAL_W2_REG_DPTR_AAEC_AAF6_GHIDRA_PASS cases="+cases+" steps="+steps+
                " selected_DPTR0_writes="+selected0+" selected_DPTR1_writes="+selected1);
    }
}
