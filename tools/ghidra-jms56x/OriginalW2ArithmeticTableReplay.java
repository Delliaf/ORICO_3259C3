// Execute original W2 table arithmetic and classified LJMP stubs through
// actual Ghidra P-code. No decompiler C or firmware-linked runtime assumed.
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.*;
import java.util.*;
import java.security.*;
import java.nio.file.*;
import java.io.*;

public class OriginalW2ArithmeticTableReplay extends GhidraScript {
    static final int[][] TABLES={
        {0x0c79,0x0c87,8,0},{0x0fa4,0x0fb2,9,0},
        {0x1bc0,0x1bc7,8,1},{0x43a2,0x43b0,13,0},
        {0x5dc1,0x5dcf,11,0},{0x7735,0x7743,13,0},
        {0x8006,0x8014,12,0},{0x81bb,0x81c9,9,0},
        {0x9540,0x954e,12,0}
    };
    Address at(String space,int a){return currentProgram.getAddressFactory().getAddressSpace(space).getAddress(a);}
    int reg(EmulatorHelper e,String s){return e.readRegister(s).intValue();}
    int mem(EmulatorHelper e,int a){return e.readMemoryByte(at("INTMEM",a))&255;}
    void must(boolean ok,String msg) throws Exception {
        if(!ok) throw new Exception("ARITH_TABLE_GHIDRA_FAIL "+msg);
    }
    public void run() throws Exception {
        must(currentProgram.getLanguageID().toString().equals("8051:BE:16:JMS56x-W2-alu-experimental"),"wrong profile");
        byte[] code=new byte[0xdf65];
        must(currentProgram.getMemory().getBytes(at("CODE",0),code)==code.length,"CODE read");
        must(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(code)).equals(
          "2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54"),"original CODE pin");
        String[] args=getScriptArgs();
        must(args.length==1||(args.length==2&&args[1].equals("--bad-oracle")),"args");
        boolean bad=args.length==2;
        int cases=0,steps=0;
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        try(BufferedWriter out=Files.newBufferedWriter(Path.of(args[0]),StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE)){
            for(int ti=0;ti<TABLES.length;ti++){
                int setup=TABLES[ti][0],base=TABLES[ti][1],count=TABLES[ti][2];
                for(int idx=0;idx<count;idx++)
                for(int bank=0;bank<4;bank++)
                for(int mode=0;mode<2;mode++){
                    monitor.checkCancelled();
                    int stub=base+3*idx;
                    int expected=((code[stub+1]&255)<<8)|(code[stub+2]&255);
                    must((code[stub]&255)==2,"original LJMP stub");
                    int seed=(idx*31+mode*19+bank*7+17)&255;
                    int psw=(seed&0xe0)|(bank<<3)|(Integer.bitCount(idx)&1);
                    byte[] ram=new byte[256];
                    for(int i=0;i<256;i++)ram[i]=(byte)(i*17+seed);
                    e.writeMemory(at("INTMEM",0),ram);
                    e.writeRegister("ACC",idx);
                    e.writeRegister("B",seed^0x53);
                    e.writeRegister("PSW",psw);
                    e.writeRegister("SP",0xa2);
                    e.writeRegister("DPTR",0x1234);
                    e.writeRegister("JM_DPTR1",0x7654);
                    e.writeRegister("JM_DPSEL",0);
                    e.writeRegister(e.getPCRegister(),setup);
                    int n=TABLES[ti][3]!=0?6:8;
                    for(int j=0;j<n;j++)
                        must(e.step(monitor),"P-code step "+setup+" idx "+idx+" step "+j+" "+e.getLastError());
                    int actual=(int)e.getExecutionAddress().getOffset();
                    if(bad&&ti==0&&idx==0&&bank==0&&mode==0)expected^=1;
                    must(actual==expected,"computed jump exact original LJMP "+String.format("%04X idx %d expected %04X got %04X",setup,idx,expected,actual));
                    must(reg(e,"JM_DPSEL")==0,"DPS stayed DPTR0");
                    StringBuilder hex=new StringBuilder(512);
                    for(int i=0;i<256;i++)hex.append(String.format("%02X",mem(e,i)));
                    out.write(String.format("%04X\t%04X\t%02X\t%d\t%d\t%d\t%04X\t%02X\t%02X\t%02X\t%02X\t%04X\t%04X\t%02X\t%s\n",
                              setup,stub,idx,bank,mode,n,actual,reg(e,"ACC"),
                              reg(e,"B"),reg(e,"PSW"),reg(e,"SP"),reg(e,"DPTR"),reg(e,"JM_DPTR1"),
                              reg(e,"JM_DPSEL"),hex.toString()));
                    cases++;steps+=n;
                }
            }
        }finally{e.dispose();}
        println("ARITH_TABLE_GHIDRA_PASS tables=9 stubs=95 cases="+cases+" steps="+steps);
    }
}
