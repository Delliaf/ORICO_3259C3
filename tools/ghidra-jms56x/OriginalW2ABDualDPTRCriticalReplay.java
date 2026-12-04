// Actual original W2 AB00 and AB1C copy routines.
// Original EA masking before original INC DPS to1, restores EA after DPS0.
// Actual independent original Ghidra12.2 P-code and old/current native.
// Synthetic EXTMEM source/dest, no real IRQ admission or ROM ABI claims.
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.*;
import java.util.*;
import java.security.*;
import java.nio.file.*;
import java.io.*;

public class OriginalW2ABDualDPTRCriticalReplay extends GhidraScript {
    static final int[] COUNTS={1,2,4,8};
    Address at(String space,int a){return currentProgram.getAddressFactory().getAddressSpace(space).getAddress(a);}
    void must(boolean ok,String msg) throws Exception {
        if(!ok)throw new Exception("W2_AB_DPS_GHIDRA_FAIL "+msg);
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
        must(HexFormat.of().formatHex(Arrays.copyOfRange(code,0xab00,0xab11)).equals(
          "a2afc2af8c838d828e858f847586000586"),"original AB00 C=EA/CLR EA/dual pointer/DPS1");
        must(HexFormat.of().formatHex(Arrays.copyOfRange(code,0xab13,0xab1c)).equals(
          "1586f0a3dbf692af22"),"original AB00 DECDPS/EA restore/RET");
        must(HexFormat.of().formatHex(Arrays.copyOfRange(code,0xab1c,0xab2d)).equals(
          "a2afc2af8c838d828e858f847586000586"),"original AB1C C=EA/CLR EA/dual pointer/DPS1");
        must(HexFormat.of().formatHex(Arrays.copyOfRange(code,0xab2b,0xab39)).equals(
          "0586e493a31586f0a3dbf592af22"),"original AB1C MOVC/DECDPS/EA restore/RET");
        String[] argv=getScriptArgs();
        must(argv.length==1||(argv.length==2&&argv[1].equals("--bad-oracle")),"usage");
        boolean bad=argv.length==2;
        int cases=0,steps=0,guarded=0,restored=0;
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        try(BufferedWriter out=Files.newBufferedWriter(Path.of(argv[0]),StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE)){
            for(int root=0;root<2;root++)
            for(int bank=0;bank<4;bank++)
            for(int ea=0;ea<2;ea++)
            for(int dps=0;dps<2;dps++)
            for(int ci=0;ci<4;ci++)
            for(int bg=0;bg<2;bg++){
                monitor.checkCancelled();
                int count=COUNTS[ci];
                int a=(19+17*ci+13*bg+7*bank+3*dps)&255;
                int b=0x5c^bg;
                int psw=(a&0xe0)|(bank<<3)|parity(a);
                int initialIE=ea!=0?0x84:0x04;
                int src=root==0?0x3420+bg*0x20:0x5600+bg*0x20;
                int dest=0x3500+bg*0x20;
                int finalA=root==0?((src+count-1)*7+0x31)&255:code[src+count-1]&255;
                int finalPSW=(psw&0x7e)|(ea<<7)|parity(finalA);
                byte[] xdata=new byte[0x200];
                for(int i=0;i<0x200;i++)xdata[i]=(byte)(i*7+0x31);
                byte[] expectedX=xdata.clone();
                for(int i=0;i<count;i++){
                    int v=root==0?xdata[src+i-0x3400]&255:code[src+i]&255;
                    expectedX[dest+i-0x3400]=(byte)v;
                }
                if(bad&&root==0&&bank==0&&ea==0&&dps==0&&ci==0&&bg==0)
                    expectedX[dest-0x3400]^=1;
                byte[] ram=new byte[256];
                for(int i=0;i<256;i++)ram[i]=(byte)(i*11+a);
                ram[0xa1]=0x65;ram[0xa2]=(byte)0xdf;
                int bo=bank*8;
                ram[bo+3]=(byte)count;
                ram[bo+4]=(byte)(dest>>8);
                ram[bo+5]=(byte)dest;
                ram[bo+6]=(byte)(src>>8);
                ram[bo+7]=(byte)src;
                byte[] expected=ram.clone();expected[bo+3]=0;
                e.writeMemory(at("INTMEM",0),ram);
                e.writeMemory(at("EXTMEM",0x3400),xdata);
                e.writeRegister("ACC",a);
                e.writeRegister("B",b);
                e.writeRegister("PSW",psw);
                e.writeRegister("SP",0xa2);
                e.writeRegister("DPTR",0x1234);
                e.writeRegister("JM_DPTR1",0x7654);
                e.writeRegister("JM_DPSEL",dps);
                put(e,"SFR",0xa8,initialIE);
                e.writeRegister(e.getPCRegister(),root==0?0xab00:0xab1c);
                int n=0,saw=0,restore=0,read=0,write=0;
                while((int)e.getExecutionAddress().getOffset()!=0xdf65 && n<150){
                    int pc=(int)e.getExecutionAddress().getOffset();
                    if((root==0&&pc>=0xab11&&pc<=0xab13)||(root==1&&pc>=0xab2d&&pc<=0xab30)){
                        must(reg(e,"JM_DPSEL")==1,"DPS1 during actual original dual copy");
                        must((mem(e,"SFR",0xa8)&0x80)==0,"EA masked DURING original selected DPS1");
                        saw++;
                    }
                    if(pc==(root==0?0xab19:0xab36))restore++;
                    if(pc==0xab11)read++;
                    if(pc==0xab15||pc==0xab32)write++;
                    must(e.step(monitor),"original P-code step "+String.format("%04X",pc)+" "+e.getLastError());
                    n++;
                }
                must((int)e.getExecutionAddress().getOffset()==0xdf65&&n<150,"original RET synthetic caller");
                must(saw==count*(root==0?3:4)&&restore==1,"original EA guard per loop");
                must(read==(root==0?count:0)&&write==count,"original synthetic XDATA I/O sites");
                for(int i=0;i<0x200;i++)must(mem(e,"EXTMEM",0x3400+i)==(expectedX[i]&255),"full synthetic XDATA expected byte "+i);
                for(int i=0;i<256;i++)must(mem(e,"INTMEM",i)==(expected[i]&255),"full original IRAM "+i);
                must(reg(e,"ACC")==finalA && reg(e,"B")==b,"ACC/B original");
                must(reg(e,"PSW")==finalPSW&&reg(e,"SP")==0xa0,"original carry ABI and RET stack");
                must(reg(e,"DPTR")==dest+count&&reg(e,"JM_DPTR1")==src+count,"source/dest DPTR0/1 final");
                must(reg(e,"JM_DPSEL")==0&&mem(e,"SFR",0xa8)==initialIE,"DPS forced0 and EA restored");
                StringBuilder hex=new StringBuilder(512);
                for(int i=0;i<256;i++)hex.append(String.format("%02X",mem(e,"INTMEM",i)));
                out.write(String.format("%d\t%d\t%d\t%d\t%d\t%d\t%d\t%04X\t%02X\t%02X\t%02X\t%02X\t%04X\t%04X\t%02X\t%02X\t%d\t%d\t%d\t%d\t%s\n",
                          root,bank,ea,dps,ci,bg,n,(int)e.getExecutionAddress().getOffset(),
                          reg(e,"ACC"),reg(e,"B"),reg(e,"PSW"),reg(e,"SP"),
                          reg(e,"DPTR"),reg(e,"JM_DPTR1"),reg(e,"JM_DPSEL"),mem(e,"SFR",0xa8),
                          read,write,saw,restore,hex.toString()));
                cases++;steps+=n;guarded+=saw;restored+=restore;
            }
        }finally{e.dispose();}
        println("ORIGINAL_W2_AB_DPS_CRITICAL_GHIDRA_PASS cases="+cases+" steps="+steps+
                " selected_DPS1_guarded="+guarded+" EA_restored="+restored);
    }
}
