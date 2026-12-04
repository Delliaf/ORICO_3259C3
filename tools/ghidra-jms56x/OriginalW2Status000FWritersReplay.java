// Independent original W2 8051 P-code, literal XDATA000F source writers.
// The Ghidra EXTMEM model is RAM-mirror only. W1C is evaluated separately
// by strict native counterfactual, never called actual silicon behavior.
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.*;
import java.util.*;
import java.security.*;
import java.nio.file.*;
import java.io.*;

public class OriginalW2Status000FWritersReplay extends GhidraScript {
    static final int[] ENTRIES={0x7144,0x9166,0x97a7,0xce9c,0xdb7b};
    static final int[] INITIAL={0x00,0x10,0x11,0xff};
    Address at(String space,int a){return currentProgram.getAddressFactory().getAddressSpace(space).getAddress(a);}
    void must(boolean ok,String msg) throws Exception {
        if(!ok)throw new Exception("W2_STATUS000F_WRITER_GHIDRA_FAIL "+msg);
    }
    int reg(EmulatorHelper e,String s){return e.readRegister(s).intValue();}
    int mem(EmulatorHelper e,String s,int a){return e.readMemoryByte(at(s,a))&255;}
    void put(EmulatorHelper e,String s,int a,int v){e.writeMemory(at(s,a),new byte[]{(byte)v});}
    int parity(int a){return Integer.bitCount(a)&1;}
    int seed(int bank,int dps,int si,int bg){return (13+41*si+19*bg+7*bank+3*dps)&255;}
    public void run() throws Exception {
        must(currentProgram.getLanguageID().toString().equals("8051:BE:16:JMS56x-W2-alu-experimental"),"wrong original profile");
        byte[] code=new byte[0xdf65];
        must(currentProgram.getMemory().getBytes(at("CODE",0),code)==code.length,"original CODE size");
        must(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(code)).equals(
          "2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54"),"original CODE pin");
        String[] literals={"90000fe030e00a7401f0","90000fe030e0107401f0",
                           "90000f7401f0","90000f7420f0","90000c74fff0a3f0a3f0a3f022"};
        for(int w=0;w<5;w++){
            byte[] pattern=HexFormat.of().parseHex(literals[w]);
            must(Arrays.equals(Arrays.copyOfRange(code,ENTRIES[w],ENTRIES[w]+pattern.length),pattern),"original exact writer bytes "+w);
        }
        String[] args=getScriptArgs();
        must(args.length==1||(args.length==2&&args[1].equals("--bad-oracle")),"usage");
        boolean bad=args.length==2;
        int cases=0,steps=0,writeCount=0;
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        try(BufferedWriter out=Files.newBufferedWriter(Path.of(args[0]),StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE)){
            for(int w=0;w<5;w++)
            for(int si=0;si<4;si++)
            for(int bank=0;bank<4;bank++)
            for(int dps=0;dps<2;dps++)
            for(int bg=0;bg<2;bg++){
                monitor.checkCancelled();
                int a=seed(bank,dps,si,bg),b=0x53^bg;
                int psw=(a&0xe0)|(bank<<3)|parity(a);
                int initialStatus=INITIAL[si],cond=initialStatus&1;
                int endpoint=w==0?(cond!=0?0x714e:0x7155):
                                 w==1?(cond!=0?0x9170:0x917d):
                                 w==2?0x97ad:w==3?0xcea2:0xdb87;
                int expectedACC=w<2&&cond==0?initialStatus:w==3?0x20:w==4?0xff:1;
                int expectedPSW=(psw&~1)|parity(expectedACC);
                int[] expectedBus={0x6a,0xa6,0x3c,initialStatus};
                int written=w==3?0x20:w==4?0xff:1;
                int expReads=w<2?1:0;
                int expWrites=w==4?4:w<2&&cond==0?0:1;
                if(expWrites>0)for(int k=w==4?0:3;k<4;k++)expectedBus[k]=written;
                if(bad&&w==0&&si==0&&bank==0&&dps==0&&bg==0)expectedBus[3]^=1;
                byte[] ram=new byte[256];
                for(int i=0;i<256;i++)ram[i]=(byte)(i*17+a);
                ram[0xa1]=0x65;ram[0xa2]=(byte)0xdf;
                e.writeMemory(at("INTMEM",0),ram);
                for(int k=0;k<4;k++)put(e,"EXTMEM",0x000c+k,(k==3?initialStatus:k==0?0x6a:k==1?0xa6:0x3c));
                e.writeRegister("ACC",a);
                e.writeRegister("B",b);
                e.writeRegister("PSW",psw);
                e.writeRegister("SP",0xa2);
                e.writeRegister("DPTR",0x1234);
                e.writeRegister("JM_DPTR1",0x7654);
                e.writeRegister("JM_DPSEL",dps);
                e.writeRegister(e.getPCRegister(),ENTRIES[w]);
                int n=0,reads=0,writes=0,writes000f=0;
                while((int)e.getExecutionAddress().getOffset()!=endpoint&&n<20){
                    int pc=(int)e.getExecutionAddress().getOffset();
                    if(pc==0x7147||pc==0x9169)reads++;
                    if(pc==0x714d||pc==0x916f||pc==0x97ac||pc==0xcea1||pc==0xdb80||pc==0xdb82||pc==0xdb84||pc==0xdb86){
                        writes++;
                        if(pc==0x714d||pc==0x916f||pc==0x97ac||pc==0xcea1||pc==0xdb86)writes000f++;
                    }
                    must(e.step(monitor),"original P-code step "+String.format("%04X",pc)+" "+e.getLastError());
                    n++;
                }
                int pc=(int)e.getExecutionAddress().getOffset();
                must(pc==endpoint&&reads==expReads&&writes==expWrites,"original exact PC and MMIO count");
                must(writes000f==(expWrites>0?1:0),"000F write count");
                for(int i=0;i<256;i++)must(mem(e,"INTMEM",i)==(ram[i]&255),"full 256B original IRAM "+String.format("%02X",i));
                must(reg(e,"ACC")==expectedACC&&reg(e,"B")==b,"ACC/B original");
                must(reg(e,"PSW")==expectedPSW&&reg(e,"SP")==0xa2,"PSW/bank/SP");
                must(reg(e,dps!=0?"JM_DPTR1":"DPTR")==0x000f,"selected DPTR");
                must(reg(e,dps!=0?"DPTR":"JM_DPTR1")==(dps!=0?0x1234:0x7654),"other DPTR preserved");
                must(reg(e,"JM_DPSEL")==dps,"DPS original");
                for(int k=0;k<4;k++)must(mem(e,"EXTMEM",0x000c+k)==expectedBus[k],"original XDATA model site "+Integer.toString(k));
                StringBuilder hex=new StringBuilder(512);
                for(int i=0;i<256;i++)hex.append(String.format("%02X",mem(e,"INTMEM",i)));
                out.write(String.format("%d\t%d\t%d\t%d\t%d\t%d\t%d\t%04X\t%02X\t%02X\t%02X\t%02X\t%04X\t%04X\t%02X\t%d\t%d\t%d\t%d\t%02X\t%02X\t%02X\t%02X\t%s\n",
                          w,si,bank,dps,bg,0,n,pc,
                          reg(e,"ACC"),reg(e,"B"),reg(e,"PSW"),reg(e,"SP"),
                          reg(e,"DPTR"),reg(e,"JM_DPTR1"),reg(e,"JM_DPSEL"),
                          reads,writes,writes000f,0,
                          mem(e,"EXTMEM",0x000c),mem(e,"EXTMEM",0x000d),
                          mem(e,"EXTMEM",0x000e),mem(e,"EXTMEM",0x000f),hex.toString()));
                cases++;steps+=n;writeCount+=writes;
            }
        }finally{e.dispose();}
        println("ORIGINAL_W2_STATUS000F_WRITERS_GHIDRA_PASS cases="+cases+" steps="+steps+" RAM_mirror_writes="+writeCount);
    }
}
