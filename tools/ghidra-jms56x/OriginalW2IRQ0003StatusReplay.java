// Actual original W2 CPU vector 0003 -> 976A original prologue PUSH
// register save, 9777 DPTR000E, 977D INC DPTR, 977E MOVX read000F.
// Selected status01 also executes original 97AC MOVX write and CLR bit72.
// Entry at original vector is software selected; no physical IRQ/source.
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.*;
import java.util.*;
import java.security.*;
import java.nio.file.*;
import java.io.*;

public class OriginalW2IRQ0003StatusReplay extends GhidraScript {
    static final int[] STATUS={0x00,0x01,0x10,0x20,0x11,0xff};
    Address at(String space,int a){return currentProgram.getAddressFactory().getAddressSpace(space).getAddress(a);}
    void must(boolean ok,String msg) throws Exception {
        if(!ok)throw new Exception("W2_IRQ0003_GHIDRA_FAIL "+msg);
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
        must(HexFormat.of().formatHex(Arrays.copyOfRange(code,0x976a,0x9781)).equals(
          "c0e0c0f0c083c082c0d075d00890000ee0f532a3e0f533"),"original five-register prologue and dynamic status 000F");
        must(HexFormat.of().formatHex(Arrays.copyOfRange(code,0x97a7,0x97b1)).equals(
          "90000f7401f0c2727f4c"),"original conditional 97AC status writer");
        String[] argv=getScriptArgs();
        must(argv.length==1||(argv.length==2&&argv[1].equals("--bad-oracle")),"usage");
        boolean bad=argv.length==2;
        int cases=0,steps=0,reader=0,writer=0;
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        try(BufferedWriter out=Files.newBufferedWriter(Path.of(argv[0]),StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE)){
            for(int si=0;si<6;si++)
            for(int bank=0;bank<4;bank++)
            for(int dps=0;dps<2;dps++)
            for(int bg=0;bg<2;bg++){
                monitor.checkCancelled();
                int a=(13+41*si+19*bg+7*bank+3*dps)&255;
                int b=0x53^bg;
                int psw=(a&0xe0)|(bank<<3)|parity(a);
                int status=STATUS[si],seedE=bg!=0?0x80:0x00;
                int next=status==0?0x97b4:(status&0x10)!=0?0x978a:(status&0x20)!=0?0x9798:0x97b1;
                boolean statusWrite=next==0x97b1;
                int expectedA=statusWrite?1:status;
                int expectedPSW=0x08|parity(expectedA);
                byte[] ram=new byte[256];
                for(int i=0;i<256;i++)ram[i]=(byte)(i*17+a);
                ram[0x2e]|=4;
                ram[0xa1]=0x65;ram[0xa2]=(byte)0xdf;
                byte[] expected=ram.clone();
                expected[0xa3]=(byte)a;expected[0xa4]=(byte)b;
                expected[0xa5]=0x12;expected[0xa6]=0x34;expected[0xa7]=(byte)psw;
                expected[0x32]=(byte)seedE;expected[0x33]=(byte)status;
                if(statusWrite){expected[0x2e]&=(byte)~4;expected[0x0f]=0x4c;}
                if(bad&&si==1&&bank==0&&dps==0&&bg==0)expected[0x33]^=1;
                e.writeMemory(at("INTMEM",0),ram);
                put(e,"EXTMEM",0x000e,seedE);
                put(e,"EXTMEM",0x000f,status);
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
                int n=0,r000e=0,r977e=0,w97ac=0;
                while((int)e.getExecutionAddress().getOffset()!=next&&n<60){
                    int pc=(int)e.getExecutionAddress().getOffset();
                    if(pc==0x977a)r000e++;
                    if(pc==0x977e)r977e++;
                    if(pc==0x97ac)w97ac++;
                    must(e.step(monitor),"original P-code step "+String.format("%04X",pc)+" "+e.getLastError());
                    n++;
                }
                int pc=(int)e.getExecutionAddress().getOffset();
                must(pc==next&&r000e==1&&r977e==1&&w97ac==(statusWrite?1:0),"vector/dataflow and conditional write");
                for(int i=0;i<256;i++)must(mem(e,"INTMEM",i)==(expected[i]&255),"full nested original IRAM "+String.format("%02X",i));
                must(reg(e,"ACC")==expectedA&&reg(e,"B")==b,"ACC/B original");
                must(reg(e,"PSW")==expectedPSW&&reg(e,"SP")==0xa7,"PSW bank1/parity and 5 PUSH stack");
                must(reg(e,dps!=0?"JM_DPTR1":"DPTR")==0x000f,"selected DPTR original");
                must(reg(e,dps!=0?"DPTR":"JM_DPTR1")==(dps!=0?0x1234:0x7654),"other DPTR intact");
                must(reg(e,"JM_DPSEL")==dps,"DPS original");
                must(mem(e,"EXTMEM",0x000e)==seedE&&mem(e,"EXTMEM",0x000f)==(statusWrite?1:status),"XDATA mirror exact");
                must(mem(e,"EXTMEM",0x000d)==0x6a&&mem(e,"EXTMEM",0x0010)==0xa6,"XDATA sentinels");
                StringBuilder hex=new StringBuilder(512);
                for(int i=0;i<256;i++)hex.append(String.format("%02X",mem(e,"INTMEM",i)));
                out.write(String.format("%d\t%d\t%d\t%d\t%d\t%d\t%04X\t%02X\t%02X\t%02X\t%02X\t%04X\t%04X\t%02X\t%d\t%d\t%d\t%d\t%02X\t%02X\t%s\n",
                          si,bank,dps,bg,0,n,pc,
                          reg(e,"ACC"),reg(e,"B"),reg(e,"PSW"),reg(e,"SP"),
                          reg(e,"DPTR"),reg(e,"JM_DPTR1"),reg(e,"JM_DPSEL"),
                          r000e+r977e,w97ac,r977e,w97ac,
                          mem(e,"EXTMEM",0x000e),mem(e,"EXTMEM",0x000f),hex.toString()));
                cases++;steps+=n;reader+=r977e;writer+=w97ac;
            }
        }finally{e.dispose();}
        println("ORIGINAL_W2_IRQ0003_GHIDRA_PASS cases="+cases+" steps="+steps+
                " dynamic_977E_reads="+reader+" conditional_97AC_writes="+writer);
    }
}
