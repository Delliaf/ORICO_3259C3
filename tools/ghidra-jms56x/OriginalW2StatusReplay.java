// Independent original W2 70A1/714E P-code replay with actual C746 LCALL
// 70A1 nested branch fixture. Exact selected original XDATA000F status,
// unknown 5008 fail-closed boundary BEFORE MOVX, no hardware interpretation.
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.*;
import java.util.*;
import java.security.*;
import java.nio.file.*;
import java.io.*;

public class OriginalW2StatusReplay extends GhidraScript {
    Address at(String space,int addr){
        return currentProgram.getAddressFactory().getAddressSpace(space).getAddress(addr);
    }
    void must(boolean ok,String msg) throws Exception {
        if(!ok)throw new Exception("ORIGINAL_W2_STATUS_GHIDRA_FAIL "+msg);
    }
    int reg(EmulatorHelper e,String s){return e.readRegister(s).intValue();}
    int mem(EmulatorHelper e,String s,int addr){return e.readMemoryByte(at(s,addr))&255;}
    void put(EmulatorHelper e,String s,int addr,int val) {
        e.writeMemory(at(s,addr),new byte[]{(byte)val});
    }
    int seed(int b,int d,int bits,int mode){
        return (13+41*bits+19*mode+7*b+3*d)&255;
    }
    int bitparity(int a){return Integer.bitCount(a)&1;}
    public void run() throws Exception {
        must(currentProgram.getLanguageID().toString().equals("8051:BE:16:JMS56x-W2-alu-experimental"),"wrong 8051 language");
        byte[] code=new byte[0xdf65];
        must(currentProgram.getMemory().getBytes(at("CODE",0),code)==code.length,"original CODE size");
        must(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(code)).equals(
          "2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54"),"original W2 CODE SHA");
        must(HexFormat.of().formatHex(Arrays.copyOfRange(code,0x70a1,0x70ab)).equals("20000302712c905008e0"),"70A1 original bytes");
        must(HexFormat.of().formatHex(Arrays.copyOfRange(code,0x712c,0x7133)).equals("90000fe030e411"),"712C original status path bytes");
        must(HexFormat.of().formatHex(Arrays.copyOfRange(code,0x7144,0x7150)).equals("90000fe030e00a7401f0c272"),"7144 original status and clear bytes");
        must(HexFormat.of().formatHex(Arrays.copyOfRange(code,0xc768,0xc76c)).equals("1270a122"),"C746 nested original LCALL bytes");
        String[] argv=getScriptArgs();
        must(argv.length==1||(argv.length==2&&argv[1].equals("--bad-oracle")),"usage");
        boolean bad=argv.length==2;
        int cases=0,steps=0;
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        try(BufferedWriter out=Files.newBufferedWriter(Path.of(argv[0]),StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE)){
            for(int family=0;family<7;family++)
            for(int bank=0;bank<4;bank++)
            for(int dps=0;dps<2;dps++)
            for(int bits=0;bits<8;bits++)
            for(int mode=0;mode<2;mode++){
                monitor.checkCancelled();
                int a=seed(bank,dps,bits,mode);
                int b=0x53^mode;
                int psw=(a&0xe0)|(bank<<3)|bitparity(a);
                int initialStatus=(family==0||family==5)?1:(family==2?0x10:(family==3?0x20:0));
                boolean fromC746=family>=5;
                boolean unqualified5008=family==4;
                byte[] ram=new byte[256];
                for(int i=0;i<256;i++)ram[i]=(byte)(i*17+a);
                ram[0x20]&=(byte)~1;
                if(unqualified5008)ram[0x20]|=1;
                ram[0x2e]|=4;
                ram[0xa1]=0x65;ram[0xa2]=(byte)0xdf;
                byte[] expected=ram.clone();
                int expectedA=unqualified5008?a:initialStatus;
                boolean status1=family==0||family==5;
                if(status1){
                    expectedA=1;
                    expected[0x2e]&=(byte)~4;
                    expected[bank*8+7]=0x4c;
                }
                int expectedPsw=(psw&~1)|bitparity(expectedA);
                int selectedDPTR=unqualified5008?0x5008:0x000f;
                int endpoint=(family==0||family==5)?0xdcd9:
                             (family==1||family==6)?0xdf65:
                             family==2?0x7133:
                             family==3?0x715c:0x70aa;
                if(fromC746){expected[0xa3]=0x6b;expected[0xa4]=(byte)0xc7;}
                if(bad&&family==0&&bank==0&&dps==0&&bits==0&&mode==0)expected[0x2e]^=4;
                e.writeMemory(at("INTMEM",0),ram);
                put(e,"EXTMEM",0x000f,initialStatus);
                put(e,"EXTMEM",0x7e20,0x5a);
                put(e,"EXTMEM",0x000e,0x6a);
                put(e,"EXTMEM",0x0010,0xa6);
                e.writeRegister("ACC",a);
                e.writeRegister("B",b);
                e.writeRegister("PSW",psw);
                e.writeRegister("SP",0xa2);
                e.writeRegister("DPTR",0x1234);
                e.writeRegister("JM_DPTR1",0x7654);
                e.writeRegister("JM_DPSEL",dps);
                e.writeRegister(e.getPCRegister(),fromC746?0xc746:0x70a1);
                int n=0,nr=0,nw=0,read000f=0,read7e20=0,write000f=0;
                while((int)e.getExecutionAddress().getOffset()!=endpoint && n<40){
                    int pc=(int)e.getExecutionAddress().getOffset();
                    if(pc==0x712f||pc==0x7147||pc==0x7158){nr++;read000f++;}
                    if(pc==0xc749){nr++;read7e20++;}
                    if(pc==0x714d){nw++;write000f++;}
                    must(e.step(monitor),"P-code step "+String.format("%04X",pc)+" "+e.getLastError());
                    n++;
                }
                int pc=(int)e.getExecutionAddress().getOffset();
                must(pc==endpoint,"bounded status frontier");
                int finalStatus=mem(e,"EXTMEM",0x000f);
                must(finalStatus==(status1?1:initialStatus)&&mem(e,"EXTMEM",0x7e20)==0x5a,"status XDATA value");
                must(mem(e,"EXTMEM",0x000e)==0x6a&&mem(e,"EXTMEM",0x0010)==0xa6,"XDATA neighbors");
                for(int i=0;i<256;i++)
                    must(mem(e,"INTMEM",i)==(expected[i]&255),"full 256-byte IRAM oracle "+String.format("%02X",i));
                must(reg(e,"ACC")==expectedA&&reg(e,"B")==b,"ACC/B");
                must(reg(e,"PSW")==expectedPsw&&reg(e,"SP")==((family==1||family==6)?0xa0:(fromC746?0xa4:0xa2)),"PSW/SP");
                must(reg(e,dps!=0?"JM_DPTR1":"DPTR")==selectedDPTR,"selected DPTR");
                must(reg(e,dps!=0?"DPTR":"JM_DPTR1")==(dps!=0?0x1234:0x7654),"other DPTR preserved");
                must(reg(e,"JM_DPSEL")==dps,"DPS preserved");
                must(read7e20==(fromC746?1:0),"C746 original XDATA read");
                must(read000f==((family==0||family==5)?2:(family==1||family==6)?3:family==2?1:family==3?3:0),"000F read count");
                must(write000f==(status1?1:0)&&nw==(status1?1:0),"000F original write count");
                StringBuilder hex=new StringBuilder(512);
                for(int i=0;i<256;i++)hex.append(String.format("%02X",mem(e,"INTMEM",i)));
                out.write(String.format("%d\t%d\t%d\t%d\t%d\t%d\t%04X\t%02X\t%02X\t%02X\t%02X\t%04X\t%04X\t%02X\t%d\t%d\t%d\t%d\t%d\t%02X\t%02X\t%s\n",
                          family,bank,dps,bits,mode,n,pc,
                          reg(e,"ACC"),reg(e,"B"),reg(e,"PSW"),reg(e,"SP"),
                          reg(e,"DPTR"),reg(e,"JM_DPTR1"),reg(e,"JM_DPSEL"),
                          nr,nw,read000f,read7e20,write000f,finalStatus,mem(e,"EXTMEM",0x7e20),hex.toString()));
                cases++;steps+=n;
            }
        }finally{e.dispose();}
        println("ORIGINAL_W2_STATUS_GHIDRA_PASS families=7 cases="+cases+" steps="+steps+" modeled_5008=zero");
    }
}
