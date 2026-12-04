// Original W2 offline callback setter machine-code replay, independently from
// native CPU source, with explicit byte effect oracle and full IRAM trace.
// Ghidra C text is not executed and no physical hardware behavior is inferred.
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.*;
import java.util.*;
import java.security.*;
import java.nio.file.*;
import java.io.*;

public class W2CallbackSetterReplay extends GhidraScript {
    static final int[] ROOTS = {0xdeec,0xdef3,0xdd7c,0xdda4,0xde40,0xde49,0xd6b9};
    int checks = 0;
    Address at(String space,int addr) {return currentProgram.getAddressFactory().getAddressSpace(space).getAddress(addr);}
    int reg(EmulatorHelper e,String s) {return e.readRegister(s).intValue();}
    int mem(EmulatorHelper e,int addr) {return e.readMemoryByte(at("INTMEM",addr))&255;}
    void must(boolean ok,String msg) throws Exception {if(!ok) throw new Exception("CALLBACK_SETTER_GHIDRA_FAIL "+msg);checks++;}
    int seedFor(int bank,int dps,int bits,int mode) {return (bits*41+mode*19+bank*7+dps*3+13)&255;}
    int bitParity(int v) {return Integer.bitCount(v)&1;}
    int expectedSteps(int root,int bits) {
        if(root==0xdd7c || root==0xdda4) return (bits&1)!=0?2:4;
        if(root==0xd6b9) return (bits&1)!=0?2:7;
        if(root==0xdeec || root==0xdef3) return 3;
        return 4;
    }
    void expectedEffect(int root,byte[] ram) throws Exception {
        boolean guard=(ram[0x22]&1)!=0;
        switch(root){
            case 0xdeec:ram[0x68]=(byte)0xd8;ram[0x69]=0x63;break;
            case 0xdef3:ram[0x6c]=(byte)0xd8;ram[0x6d]=(byte)0x83;break;
            case 0xdd7c:if(!guard){ram[0x5c]=(byte)0x9c;ram[0x5d]=0x0d;}break;
            case 0xdda4:if(!guard){ram[0x54]=(byte)0xdf;ram[0x55]=0x45;}break;
            case 0xde40:ram[0x21]&=(byte)~0x10;ram[0x58]=(byte)0xdf;ram[0x59]=0x58;break;
            case 0xde49:ram[0x22]&=(byte)~0x08;ram[0x60]=(byte)0xdf;ram[0x61]=0x5b;break;
            case 0xd6b9:if(!guard){ram[0x22]|=0x01;ram[0x6c]=(byte)0xbd;ram[0x6d]=(byte)0xe2;ram[0x5c]=(byte)0xdd;ram[0x5d]=0x7c;}break;
            default:throw new Exception("unexpected root");
        }
    }
    public void run() throws Exception {
        must(currentProgram.getLanguageID().toString().equals("8051:BE:16:JMS56x-W2-alu-experimental"),"wrong profile");
        byte[] code = new byte[0xdf65];
        must(currentProgram.getMemory().getBytes(at("CODE",0),code)==code.length,"CODE read");
        must(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(code)).equals(
             "2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54"),"original CODE pin");
        String[] args = getScriptArgs();
        must(args.length==1 || (args.length==2 && args[1].equals("--bad-oracle")),"args");
        boolean bad=args.length==2;
        int cases=0,steps=0;
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        try(BufferedWriter out=Files.newBufferedWriter(Path.of(args[0]),StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE)){
            for(int root:ROOTS)
            for(int bank=0;bank<4;bank++)
            for(int dps=0;dps<2;dps++)
            for(int bits=0;bits<8;bits++)
            for(int mode=0;mode<2;mode++){
                monitor.checkCancelled();
                int a=seedFor(bank,dps,bits,mode);
                int psw=(a&0xe0)|(bank<<3)|bitParity(a);
                int b=0x53^mode;
                byte[] ram=new byte[256];
                for(int i=0;i<256;i++)ram[i]=(byte)(i*17+a);
                ram[0x22]=(byte)((ram[0x22]&~0x09)|((bits&1)!=0?1:0)|((bits&2)!=0?8:0));
                ram[0x21]=(byte)((ram[0x21]&~0x10)|((bits&4)!=0?0x10:0));
                ram[0xa1]=0x65;ram[0xa2]=(byte)0xdf;
                byte[] expected=ram.clone();
                expectedEffect(root,expected);
                if(bad && root==0xdeec && bank==0 && dps==0 && bits==0 && mode==0) expected[0x68]^=1;
                e.writeMemory(at("INTMEM",0),ram);
                e.writeRegister("ACC",a);e.writeRegister("B",b);
                e.writeRegister("PSW",psw);e.writeRegister("SP",0xa2);
                e.writeRegister("DPTR",0x1234);e.writeRegister("JM_DPTR1",0x7654);
                e.writeRegister("JM_DPSEL",dps);
                e.writeRegister(e.getPCRegister(),root);
                int n=0,pc=root;
                while(pc!=0xdf65 && n<16){
                    must(e.step(monitor),"P-code step "+root+" "+pc+" "+e.getLastError());
                    n++;pc=(int)e.getExecutionAddress().getOffset();
                }
                must(pc==0xdf65 && n==expectedSteps(root,bits),"return/step");
                must(reg(e,"ACC")==a && reg(e,"B")==b,"ACC/B");
                must(reg(e,"PSW")==psw && reg(e,"SP")==0xa0,"PSW/SP");
                must(reg(e,"DPTR")==0x1234 && reg(e,"JM_DPTR1")==0x7654 &&
                     reg(e,"JM_DPSEL")==dps,"DPTRs/DPS");
                StringBuilder hex=new StringBuilder(512);
                for(int i=0;i<256;i++){
                    int actual=mem(e,i);
                    must(actual==(expected[i]&255),"IRAM "+String.format("%04X %02X",root,i));
                    hex.append(String.format("%02X",actual));
                }
                out.write(String.format("%04X\t%d\t%d\t%d\t%d\t%d\t%04X\t%02X\t%02X\t%02X\t%02X\t%04X\t%04X\t%02X\t%s\n",
                          root,bank,dps,bits,mode,n,pc,reg(e,"ACC"),reg(e,"B"),
                          reg(e,"PSW"),reg(e,"SP"),reg(e,"DPTR"),reg(e,"JM_DPTR1"),
                          reg(e,"JM_DPSEL"),hex.toString()));
                cases++;steps+=n;
            }
        }finally{e.dispose();}
        println("CALLBACK_SETTER_GHIDRA_PASS entries=7 cases="+cases+" steps="+steps+" checks="+checks+" oracle=byte_exact");
    }
}
