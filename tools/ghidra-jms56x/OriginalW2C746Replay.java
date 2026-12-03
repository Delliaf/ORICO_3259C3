// Independent original W2 C746 P-code bounded by known status/dispatch
// helper frontiers, no presumed callback return, port/hardware IRQ or C ABI.
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.*;
import java.util.*;
import java.security.*;
import java.nio.file.*;
import java.io.*;

public class OriginalW2C746Replay extends GhidraScript {
    Address at(String space,int addr){
        return currentProgram.getAddressFactory().getAddressSpace(space).getAddress(addr);
    }
    void must(boolean ok,String msg) throws Exception {
        if(!ok)throw new Exception("ORIGINAL_W2_C746_GHIDRA_FAIL "+msg);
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
        must(HexFormat.of().formatHex(Arrays.copyOfRange(code,0xc746,0xc753)).equals("907e20e0700ed20790346c04f0"),"C746 original prefix");
        must(HexFormat.of().formatHex(Arrays.copyOfRange(code,0xc75a,0xc763)).equals("20720b7568d27569db"),"C75A original pointer branch");
        String[] argv=getScriptArgs();
        must(argv.length==1||(argv.length==2&&argv[1].equals("--bad-oracle")),"usage");
        boolean bad=argv.length==2;
        int cases=0,steps=0;
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        try(BufferedWriter out=Files.newBufferedWriter(Path.of(argv[0]),StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE)){
            for(int branch=0;branch<3;branch++)
            for(int bank=0;bank<4;bank++)
            for(int dps=0;dps<2;dps++)
            for(int bits=0;bits<8;bits++)
            for(int mode=0;mode<2;mode++){
                monitor.checkCancelled();
                int a=seed(bank,dps,bits,mode);
                int b=0x53^mode;
                int psw=(a&0xe0)|(bank<<3)|bitparity(a);
                int set=(branch==2 || (branch==0 && (bits&1)!=0))?1:0;
                byte[] ram=new byte[256];
                for(int i=0;i<256;i++)ram[i]=(byte)(i*17+a);
                ram[0x2e]=(byte)((ram[0x2e]&~4)|(set!=0?4:0));
                ram[0xa1]=0x65;ram[0xa2]=(byte)0xdf;
                byte[] expected=ram.clone();
                int x7e20=branch==0?0:0x5a,x346c=a^0x3c;
                int expectedA=branch==0?1:0x5a;
                int expectedPsw=(psw&~1)|bitparity(expectedA);
                int selectedDPTR=branch==0?0x346c:0x7e20;
                int endpoint=branch==0?0xc753:branch==1?0xc763:0xc768;
                if(branch==0)expected[0x20]|=(byte)0x80;
                if(branch==1){expected[0x68]=(byte)0xd2;expected[0x69]=(byte)0xdb;}
                if(bad&&branch==0&&bank==0&&dps==0&&bits==0&&mode==0)expected[0x20]^=(byte)0x80;
                e.writeMemory(at("INTMEM",0),ram);
                put(e,"EXTMEM",0x7e20,x7e20);
                put(e,"EXTMEM",0x346c,x346c);
                put(e,"EXTMEM",0x7e1f,0x6a);
                put(e,"EXTMEM",0x7e21,0xa6);
                put(e,"EXTMEM",0x346b,0x5a);
                put(e,"EXTMEM",0x346d,0xa5);
                e.writeRegister("ACC",a);
                e.writeRegister("B",b);
                e.writeRegister("PSW",psw);
                e.writeRegister("SP",0xa2);
                e.writeRegister("DPTR",0x1234);
                e.writeRegister("JM_DPTR1",0x7654);
                e.writeRegister("JM_DPSEL",dps);
                e.writeRegister(e.getPCRegister(),0xc746);
                int n=0,nr=0,nw=0,lastR=0,lastW=0;
                while((int)e.getExecutionAddress().getOffset()!=endpoint && n<16){
                    int pc=(int)e.getExecutionAddress().getOffset();
                    if(pc==0xc749){nr++;lastR=0x7e20;}
                    if(pc==0xc752){nw++;lastW=0x346c;}
                    must(e.step(monitor),"P-code step "+String.format("%04X",pc)+" "+e.getLastError());
                    n++;
                }
                int pc=(int)e.getExecutionAddress().getOffset();
                must(pc==endpoint&&n==(branch==0?7:branch==1?6:4),"bounded frontier/steps");
                for(int i=0;i<256;i++)
                    must(mem(e,"INTMEM",i)==(expected[i]&255),"full 256-byte IRAM oracle "+String.format("%02X",i));
                must(reg(e,"ACC")==expectedA&&reg(e,"B")==b,"ACC/B");
                must(reg(e,"PSW")==expectedPsw&&reg(e,"SP")==0xa2,"PSW/SP");
                must(reg(e,dps!=0?"JM_DPTR1":"DPTR")==selectedDPTR,"selected DPTR");
                must(reg(e,dps!=0?"DPTR":"JM_DPTR1")==(dps!=0?0x1234:0x7654),"other DPTR preserved");
                must(reg(e,"JM_DPSEL")==dps,"DPS preserved");
                must(nr==1&&nw==(branch==0?1:0),"explicit original MOVX operation count");
                must(lastR==0x7e20&&lastW==(branch==0?0x346c:0),"original MOVX sites");
                int final7e20=mem(e,"EXTMEM",0x7e20),final346c=mem(e,"EXTMEM",0x346c);
                must(final7e20==x7e20 && final346c==(branch==0?1:x346c),"XDATA effects");
                must(mem(e,"EXTMEM",0x7e1f)==0x6a&&mem(e,"EXTMEM",0x7e21)==0xa6
                    &&mem(e,"EXTMEM",0x346b)==0x5a&&mem(e,"EXTMEM",0x346d)==0xa5,"XDATA neighbors");
                StringBuilder hex=new StringBuilder(512);
                for(int i=0;i<256;i++)hex.append(String.format("%02X",mem(e,"INTMEM",i)));
                out.write(String.format("%d\t%d\t%d\t%d\t%d\t%d\t%04X\t%02X\t%02X\t%02X\t%02X\t%04X\t%04X\t%02X\t%d\t%d\t%04X\t%04X\t%02X\t%02X\t%02X\t%02X\t%02X\t%02X\t%s\n",
                          branch,bank,dps,bits,mode,n,pc,
                          reg(e,"ACC"),reg(e,"B"),reg(e,"PSW"),reg(e,"SP"),
                          reg(e,"DPTR"),reg(e,"JM_DPTR1"),reg(e,"JM_DPSEL"),
                          nr,nw,lastR,lastW,final7e20,final346c,
                          mem(e,"EXTMEM",0x7e1f),mem(e,"EXTMEM",0x7e21),
                          mem(e,"EXTMEM",0x346b),mem(e,"EXTMEM",0x346d),hex.toString()));
                cases++;steps+=n;
            }
        }finally{e.dispose();}
        println("ORIGINAL_W2_C746_GHIDRA_PASS paths=3 cases="+cases+" steps="+steps);
    }
}
