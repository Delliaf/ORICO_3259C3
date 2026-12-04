// Original W2 D713 and D724 original IE bit changes and SFR E8 frontiers.
// Ghidra P-code treats SFR E8 as ordinary COPY; shadow continuation measured
// ONLY to flag generic emulator model behavior, never qualified as real silicon.
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.*;
import java.util.*;
import java.security.*;
import java.nio.file.*;
import java.io.*;

public class OriginalW2D713D724E8FrontierReplay extends GhidraScript {
    Address at(String space,int a){return currentProgram.getAddressFactory().getAddressSpace(space).getAddress(a);}
    void must(boolean ok,String msg) throws Exception {
        if(!ok)throw new Exception("W2_D713_D724_E8_GHIDRA_FAIL "+msg);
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
        must(HexFormat.of().formatHex(Arrays.copyOfRange(code,0xd713,0xd724)).equals(
          "30080da20592a8a20492af856ee8c20822"),"original D713 IE/E8 source");
        must(HexFormat.of().formatHex(Arrays.copyOfRange(code,0xd724,0xd735)).equals(
          "300b0da20a92a8a20992af856fe8c20b22"),"original D724 IE/E8 source");
        String[] argv=getScriptArgs();
        must(argv.length==1||(argv.length==2&&argv[1].equals("--bad-oracle")),"usage");
        boolean bad=argv.length==2;
        int cases=0,steps=0,shadowWrites=0,sourceTraps=0,returns=0;
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        try(BufferedWriter out=Files.newBufferedWriter(Path.of(argv[0]),StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE)){
            for(int root=0;root<2;root++)
            for(int bank=0;bank<4;bank++)
            for(int gate=0;gate<2;gate++)
            for(int bits=0;bits<4;bits++)
            for(int seed=0;seed<2;seed++)
            for(int bg=0;bg<2;bg++){
                monitor.checkCancelled();
                int a=(19+17*bits+13*bg+7*bank+3*seed)&255;
                int b=0x5c^bg;
                int psw=(a&0xe0)|(bank<<3)|parity(a);
                int initialIE=seed!=0?0x96:0x16;
                int initialE8=0x37^seed;
                int payload=(root!=0?0x5c:0xa6)^bg;
                int pcStart=root!=0?0xd724:0xd713;
                int pcTrap=root!=0?0xd72f:0xd71e;
                int pcEnd=gate!=0?pcTrap:0xdf65;
                int expectedIE=gate!=0?((initialIE&0x7e)|(bits&1)|((bits&2)<<6)):initialIE;
                int expectedPSW=gate!=0?((psw&0x7f)|((bits&2)<<6)):psw;
                if(bad&&root==0&&bank==0&&gate==1&&bits==0&&seed==0&&bg==0)
                    expectedIE^=1;
                byte[] ram=new byte[256];
                for(int i=0;i<256;i++)ram[i]=(byte)(i*11+a);
                ram[0xa1]=0x65;ram[0xa2]=(byte)0xdf;
                if(root==0){
                    ram[0x20]=(byte)((ram[0x20]&~0x30)|((bits&1)<<5)|((bits&2)<<3));
                    ram[0x21]=(byte)((ram[0x21]&~0x01)|gate);
                    ram[0x6e]=(byte)payload;
                }else{
                    ram[0x21]=(byte)((ram[0x21]&~0x0e)|((bits&1)<<2)|(bits&2)|(gate<<3));
                    ram[0x6f]=(byte)payload;
                }
                e.writeMemory(at("INTMEM",0),ram);
                put(e,"SFR",0xa8,initialIE);
                put(e,"SFR",0xe8,initialE8);
                e.writeRegister("ACC",a);
                e.writeRegister("B",b);
                e.writeRegister("PSW",psw);
                e.writeRegister("SP",0xa2);
                e.writeRegister("DPTR",0x1234);
                e.writeRegister("JM_DPTR1",0x7654);
                e.writeRegister("JM_DPSEL",seed);
                e.writeRegister(e.getPCRegister(),pcStart);
                int n=0;
                while((int)e.getExecutionAddress().getOffset()!=pcEnd&&n<20){
                    int pc=(int)e.getExecutionAddress().getOffset();
                    must(e.step(monitor),"original P-code step "+String.format("%04X",pc)+" "+e.getLastError());
                    n++;
                }
                int pc=(int)e.getExecutionAddress().getOffset();
                must(pc==pcEnd&&n==(gate!=0?5:2),"original guarded branch/strict frontier");
                for(int i=0;i<256;i++)must(mem(e,"INTMEM",i)==(ram[i]&255),"full original IRAM "+i);
                must(reg(e,"ACC")==a&&reg(e,"B")==b,"ACC/B original");
                must(reg(e,"PSW")==expectedPSW&&reg(e,"SP")==(gate!=0?0xa2:0xa0),"PSW CY and bounded RET");
                must(reg(e,"DPTR")==0x1234&&reg(e,"JM_DPTR1")==0x7654&&reg(e,"JM_DPSEL")==seed,"both DPTRs and DPS preserved");
                must(mem(e,"SFR",0xa8)==expectedIE,"IE0/EA original source bit semantics");
                must(mem(e,"SFR",0xe8)==initialE8,"SFR E8 not written before trap frontier");
                StringBuilder hex=new StringBuilder(512);
                for(int i=0;i<256;i++)hex.append(String.format("%02X",mem(e,"INTMEM",i)));
                out.write(String.format("%d\t%d\t%d\t%d\t%d\t%d\t%d\t%04X\t%02X\t%02X\t%02X\t%02X\t%04X\t%04X\t%02X\t%02X\t%02X\t%d\t%s\n",
                          root,bank,gate,bits,seed,bg,n,pc,
                          reg(e,"ACC"),reg(e,"B"),reg(e,"PSW"),reg(e,"SP"),
                          reg(e,"DPTR"),reg(e,"JM_DPTR1"),reg(e,"JM_DPSEL"),
                          mem(e,"SFR",0xa8),mem(e,"SFR",0xe8),gate,hex.toString()));
                if(gate!=0){
                    // Explicit proof of Ghidra's default SFR E8 shadow behavior:
                    // a generic COPY, not an actual modeled physical E8 device.
                    must(e.step(monitor),"Ghidra generic SFR E8 COPY "+e.getLastError());
                    must((int)e.getExecutionAddress().getOffset()==(root!=0?0xd732:0xd721),"Ghidra P-code stepped E8");
                    must(mem(e,"SFR",0xe8)==payload,"Ghidra SFR shadow holds original source payload");
                    shadowWrites++;sourceTraps++;
                } else returns++;
                cases++;steps+=n;
            }
        }finally{e.dispose();}
        println("ORIGINAL_W2_D713_D724_E8_GHIDRA_FRONTIER_PASS cases="+cases+
                " steps_before_frontier="+steps+" hypothetical_shadow_E8_writes="+shadowWrites+
                " native_only_refusal_frontiers="+sourceTraps+" original_RET="+returns);
    }
}
