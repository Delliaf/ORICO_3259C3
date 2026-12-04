// Genuine original W2 59F7 -> 59FA R1/R2 into DPL/DPH,
// MOVX @DPTR, CODE MOVC and IRAM @R1 source variants.
// 5A07 MOVX @R1 hardware page-mode is a strict FRONTIER, not executed.
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.*;
import java.util.*;
import java.security.*;
import java.nio.file.*;
import java.io.*;

public class OriginalW2R1R2ReadModes59F7Replay extends GhidraScript {
    static final int[] MODES={0,1,2,0xfe};
    Address at(String space,int a){return currentProgram.getAddressFactory().getAddressSpace(space).getAddress(a);}
    void must(boolean ok,String msg) throws Exception {
        if(!ok)throw new Exception("W2_R1R2_GHIDRA_FAIL "+msg);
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
        must(HexFormat.of().formatHex(Arrays.copyOfRange(code,0x59f7,0x5a10)).equals(
          "bb010689828a83e0225002e722bbfe02e32289828a83e49322"),"original 59F7 source gates and 5A07 frontier");
        String[] argv=getScriptArgs();
        must(argv.length==1||(argv.length==2&&argv[1].equals("--bad-oracle")),"usage");
        boolean bad=argv.length==2;
        int cases=0,steps=0,ext=0,codeReads=0,iram=0,frontiers=0;
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        try(BufferedWriter out=Files.newBufferedWriter(Path.of(argv[0]),StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE)){
            for(int mi=0;mi<4;mi++)
            for(int bank=0;bank<4;bank++)
            for(int dps=0;dps<2;dps++)
            for(int bg=0;bg<2;bg++)
            for(int ea=0;ea<2;ea++){
                monitor.checkCancelled();
                int mode=MODES[mi],ptr=0x3431+bg*0x10,ptr1=0x3510+bg*0x10;
                int ptrLow=ptr&255;
                int a=(19+17*mi+13*bg+7*bank+3*dps)&255;
                int b=0x5c^bg;
                int psw=(a&0xe0)|(bank<<3)|parity(a);
                int finalPC=mi==3?0x5a07:0xdf65;
                byte[] xdata=new byte[0x200];
                for(int i=0;i<0x200;i++)xdata[i]=(byte)(i*13+0x71);
                byte[] ram=new byte[256];
                for(int i=0;i<256;i++)ram[i]=(byte)(i*11+a);
                ram[0xa1]=0x65;ram[0xa2]=(byte)0xdf;
                int bo=bank*8;
                ram[bo+1]=(byte)ptrLow;ram[bo+2]=(byte)(ptr>>8);ram[bo+3]=(byte)mode;
                int address=dps!=0?ptr1:ptr;
                int finalA=mi==0?ram[ptrLow]&255:(mi==1?xdata[address-0x3400]&255:(mi==2?code[address]&255:a));
                int finalCY=(mi==0||mi==2)?1:0;
                int finalPSW=(psw&0x7e)|(finalCY<<7)|parity(finalA);
                if(bad&&mi==1&&bank==0&&dps==0&&bg==0&&ea==0)finalA^=1;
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
                e.writeRegister(e.getPCRegister(),0x59f7);
                int n=0,readsite=0,codeSite=0,iramSite=0;
                while((int)e.getExecutionAddress().getOffset()!=finalPC&&n<20){
                    int pc=(int)e.getExecutionAddress().getOffset();
                    if(pc==0x59fe)readsite++;
                    if(pc==0x5a0e)codeSite++;
                    if(pc==0x5a02)iramSite++;
                    must(e.step(monitor),"original P-code step "+String.format("%04X",pc)+" "+e.getLastError());
                    n++;
                }
                int expectedSteps=mi==0?4:(mi==1?5:(mi==2?8:3));
                must((int)e.getExecutionAddress().getOffset()==finalPC&&n==expectedSteps&&readsite==(mi==1?1:0)&&
                     codeSite==(mi==2?1:0)&&iramSite==(mi==0?1:0),"original R3 source selection, bounded original PC");
                for(int i=0;i<256;i++)must(mem(e,"INTMEM",i)==(ram[i]&255),"no original IRAM mutations "+i);
                if(reg(e,"ACC")!=finalA)throw new Exception("W2_R1R2_GHIDRA_FAIL ACC expected oracle");
                must(reg(e,"B")==b&&reg(e,"PSW")==finalPSW,"PSW/ACC parity and CJNE carry");
                must(reg(e,"SP")==(mi==3?0xa2:0xa0),"original RET or frontier SP");
                must(reg(e,"DPTR")==((mi==1||mi==2)?ptr:0x1244),"R1/R2 into DPTR0 only on 1,2");
                must(reg(e,"JM_DPTR1")==ptr1,"selected DPTR1 preserved under DPS1");
                must(reg(e,"JM_DPSEL")==dps&&mem(e,"SFR",0xa8)==(ea!=0?0x84:0x04),"DPS and IE unchanged");
                for(int i=0;i<0x200;i++)must(mem(e,"EXTMEM",0x3400+i)==(xdata[i]&255),"read-only XDATA "+i);
                StringBuilder hex=new StringBuilder(512);
                for(int i=0;i<256;i++)hex.append(String.format("%02X",mem(e,"INTMEM",i)));
                out.write(String.format("%d\t%d\t%d\t%d\t%d\t%d\t%04X\t%02X\t%02X\t%02X\t%02X\t%04X\t%04X\t%02X\t%02X\t%d\t%d\t%d\t%d\t%s\n",
                          mi,bank,dps,bg,ea,n,(int)e.getExecutionAddress().getOffset(),
                          reg(e,"ACC"),reg(e,"B"),reg(e,"PSW"),reg(e,"SP"),
                          reg(e,"DPTR"),reg(e,"JM_DPTR1"),reg(e,"JM_DPSEL"),
                          mem(e,"SFR",0xa8),readsite,readsite,codeSite,iramSite,hex.toString()));
                cases++;steps+=n;ext+=readsite;codeReads+=codeSite;iram+=iramSite;frontiers+=(mi==3?1:0);
            }
        }finally{e.dispose();}
        println("ORIGINAL_W2_R1R2_59F7_GHIDRA_PASS cases="+cases+" steps="+steps+
                " XDATA_reads="+ext+" CODE_reads="+codeReads+" IRAM_reads="+iram+" 5A07_frontiers="+frontiers);
    }
}
