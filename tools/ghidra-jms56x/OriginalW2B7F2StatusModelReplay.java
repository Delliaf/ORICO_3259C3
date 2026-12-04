// Original W2 B7F2 -> LCALL DB7B -> B7FF re-read -> B800 branch.
// This P-code engine uses RAM mirror only: W1C is native counterfactual.
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.*;
import java.util.*;
import java.security.*;
import java.nio.file.*;
import java.io.*;

public class OriginalW2B7F2StatusModelReplay extends GhidraScript {
    static final int[] STATUS={0x00,0x10,0x11,0xff};
    Address at(String space,int a){return currentProgram.getAddressFactory().getAddressSpace(space).getAddress(a);}
    void must(boolean ok,String msg) throws Exception {
        if(!ok)throw new Exception("W2_B7F2_GHIDRA_FAIL "+msg);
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
        must(HexFormat.of().formatHex(Arrays.copyOfRange(code,0xb7f2,0xb803)).equals(
          "90000fe030e43012db7b90000fe020e426"),"original B7F2 computed status prefix");
        must(HexFormat.of().formatHex(Arrays.copyOfRange(code,0xdb7b,0xdb88)).equals(
          "90000c74fff0a3f0a3f0a3f022"),"original DB7B sequential and RET");
        String[] argv=getScriptArgs();
        must(argv.length==1||(argv.length==2&&argv[1].equals("--bad-oracle")),"usage");
        boolean bad=argv.length==2;
        int cases=0,steps=0,calledTotal=0;
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        try(BufferedWriter out=Files.newBufferedWriter(Path.of(argv[0]),StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE)){
            for(int si=0;si<4;si++)
            for(int bank=0;bank<4;bank++)
            for(int dps=0;dps<2;dps++)
            for(int bg=0;bg<2;bg++){
                monitor.checkCancelled();
                int a=(13+41*si+19*bg+7*bank+3*dps)&255;
                int b=0x53^bg;
                int psw=(a&0xe0)|(bank<<3)|parity(a);
                int initial=STATUS[si],bit4=(initial&0x10)!=0?1:0;
                int expectedACC=bit4!=0?0xff:initial;
                int expectedPSW=(psw&~1)|parity(expectedACC);
                int[] expectedBus={0x6a,0xa6,0x3c,initial};
                if(bit4!=0)Arrays.fill(expectedBus,0xff);
                if(bad&&si==1&&bank==0&&dps==0&&bg==0)expectedBus[3]^=1;
                byte[] ram=new byte[256];
                for(int i=0;i<256;i++)ram[i]=(byte)(i*17+a);
                ram[0xa1]=0x65;ram[0xa2]=(byte)0xdf;
                byte[] expected=ram.clone();
                if(bit4!=0){expected[0xa3]=(byte)0xfc;expected[0xa4]=(byte)0xb7;}
                e.writeMemory(at("INTMEM",0),ram);
                for(int k=0;k<4;k++)put(e,"EXTMEM",0x000c+k,(k==3?initial:k==0?0x6a:k==1?0xa6:0x3c));
                e.writeRegister("ACC",a);
                e.writeRegister("B",b);
                e.writeRegister("PSW",psw);
                e.writeRegister("SP",0xa2);
                e.writeRegister("DPTR",0x1234);
                e.writeRegister("JM_DPTR1",0x7654);
                e.writeRegister("JM_DPSEL",dps);
                e.writeRegister(e.getPCRegister(),0xb7f2);
                int n=0,reads=0,writes=0,called=0,retested=0;
                while((int)e.getExecutionAddress().getOffset()!=0xb829&&n<28){
                    int pc=(int)e.getExecutionAddress().getOffset();
                    if(pc==0xb7f9)called++;
                    if(pc==0xb7ff)retested++;
                    if(pc==0xb7f5||pc==0xb7ff)reads++;
                    if(pc==0xdb80||pc==0xdb82||pc==0xdb84||pc==0xdb86)writes++;
                    must(e.step(monitor),"original P-code step "+String.format("%04X",pc)+" "+e.getLastError());
                    n++;
                }
                int pc=(int)e.getExecutionAddress().getOffset();
                must(pc==0xb829 && n==(bit4!=0?17:3),"original branch frontier and steps");
                must(called==bit4&&retested==bit4&&reads==(bit4!=0?2:1)&&writes==(bit4!=0?4:0),"real original LCALL and XDATA ledger");
                for(int i=0;i<256;i++)must(mem(e,"INTMEM",i)==(expected[i]&255),"full nested IRAM "+String.format("%02X",i));
                must(reg(e,"ACC")==expectedACC&&reg(e,"B")==b,"ACC/B original");
                must(reg(e,"PSW")==expectedPSW&&reg(e,"SP")==0xa2,"PSW bank/SP nested RET");
                must(reg(e,dps!=0?"JM_DPTR1":"DPTR")==0x000f,"selected DPTR");
                must(reg(e,dps!=0?"DPTR":"JM_DPTR1")==(dps!=0?0x1234:0x7654),"other DPTR intact");
                must(reg(e,"JM_DPSEL")==dps,"DPS original");
                for(int k=0;k<4;k++)must(mem(e,"EXTMEM",0x000c+k)==expectedBus[k],"XDATA mirror "+Integer.toString(k));
                StringBuilder hex=new StringBuilder(512);
                for(int i=0;i<256;i++)hex.append(String.format("%02X",mem(e,"INTMEM",i)));
                out.write(String.format("%d\t%d\t%d\t%d\t%d\t%d\t%04X\t%02X\t%02X\t%02X\t%02X\t%04X\t%04X\t%02X\t%d\t%d\t%d\t%d\t%02X\t%02X\t%02X\t%02X\t%s\n",
                          si,bank,dps,bg,0,n,pc,
                          reg(e,"ACC"),reg(e,"B"),reg(e,"PSW"),reg(e,"SP"),
                          reg(e,"DPTR"),reg(e,"JM_DPTR1"),reg(e,"JM_DPSEL"),
                          reads,writes,called,retested,
                          mem(e,"EXTMEM",0x000c),mem(e,"EXTMEM",0x000d),
                          mem(e,"EXTMEM",0x000e),mem(e,"EXTMEM",0x000f),hex.toString()));
                cases++;steps+=n;calledTotal+=called;
            }
        }finally{e.dispose();}
        println("ORIGINAL_W2_B7F2_GHIDRA_PASS cases="+cases+" steps="+steps+" actual_LCALL_DB7B="+calledTotal);
    }
}
