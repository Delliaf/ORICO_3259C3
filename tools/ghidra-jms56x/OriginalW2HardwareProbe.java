// Independent Ghidra P-code replay of two original W2 Dual DPTR helpers
// and Phase21 SPI PIO sequence. Synthetic memory/response only, never hardware.
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.*;
import java.util.*;
import java.security.*;
public class OriginalW2HardwareProbe extends GhidraScript {
    int checks=0,steps=0,dpCases=0,spiCases=0;
    Address a(String s,long x){return currentProgram.getAddressFactory().getAddressSpace(s).getAddress(x);}
    int reg(EmulatorHelper e,String s){return e.readRegister(s).intValue();}
    boolean banked(){return currentProgram.getLanguageID().toString().contains("-alu-experimental");}
    void set(EmulatorHelper e,String s,int x){
        if(banked()&&s.matches("R[0-7]"))e.writeMemory(a("INTMEM",(reg(e,"PSW")&0x18)+(s.charAt(1)-'0')),new byte[]{(byte)x});
        else e.writeRegister(s,x);
    }
    void check(boolean b,String why)throws Exception{if(!b)throw new Exception(why);checks++;}
    int get(EmulatorHelper e,String s,int p){return e.readMemoryByte(a(s,p))&255;}
    void put(EmulatorHelper e,String s,int p,int v){e.writeMemory(a(s,p),new byte[]{(byte)v});}
    void start(EmulatorHelper e,int entry,int acc){
        set(e,"SP",0xa2);set(e,"PSW",0);set(e,"ACC",acc);set(e,"B",0);
        set(e,"DPTR",0);set(e,"JM_DPTR1",0);set(e,"JM_DPSEL",0);
        for(int i=0;i<8;i++)set(e,"R"+i,0);
        put(e,"INTMEM",0xa1,0x65);put(e,"INTMEM",0xa2,0xdf);
        e.writeRegister(e.getPCRegister(),entry);
    }
    boolean done(EmulatorHelper e){return e.getExecutionAddress().equals(a("CODE",0xdf65));}
    void step(EmulatorHelper e)throws Exception{
        if(!e.step(monitor))throw new Exception("P-code failure at "+e.getExecutionAddress()+": "+e.getLastError());
        steps++;
    }
    void dptr(EmulatorHelper e,int entry,int length,int ea)throws Exception{
        int src=entry==0xab00?0x31f0:0x5be0,dst=entry==0xab00?0x53f0:0x3bf0,bytes=length==0?256:length;
        start(e,entry,0);set(e,"R3",length);set(e,"R4",dst>>8);set(e,"R5",dst&255);set(e,"R6",src>>8);set(e,"R7",src&255);
        // Ghidra's legacy BITS space is distinct from SFR storage. Seed/read the bit
        // used by this fragment; this is not a proof of cross-alias semantics.
        if(banked())put(e,"SFR",0xa8,0x35|(ea<<7));else put(e,"BITS",0xaf,ea);
        byte[] expected=new byte[bytes];
        for(int i=0;i<bytes;i++){
            int v=entry==0xab00?(i*17+length)&255:currentProgram.getMemory().getByte(a("CODE",src+i))&255;
            if(entry==0xab00)put(e,"EXTMEM",src+i,v);
            expected[i]=(byte)v;put(e,"EXTMEM",dst+i,v^255);
        }
        put(e,"EXTMEM",dst-1,0x5a);put(e,"EXTMEM",dst+bytes,0xa5);
        for(int i=0;i<8192&&!done(e);i++)step(e);
        check(done(e),"Dual DPTR return budget");
        check(reg(e,"SP")==0xa0,"Dual DPTR SP");
        check(reg(e,"JM_DPSEL")==0,"Dual DPTR selector restored");
        check(banked()?get(e,"SFR",0xa8)==(0x35|(ea<<7)):get(e,"BITS",0xaf)==ea,"EA bit restored");
        for(int i=0;i<bytes;i++)check(get(e,"EXTMEM",dst+i)==(expected[i]&255),"Dual DPTR copied byte");
        check(get(e,"EXTMEM",dst-1)==0x5a&&get(e,"EXTMEM",dst+bytes)==0xa5,"Dual DPTR neighbor");
        dpCases++;
    }
    record Write(int addr,int value){}
    void spi(EmulatorHelper e,int input,int busy,int[] reply,boolean hang)throws Exception{
        start(e,0xa22a,input);
        for(int i=0;i<4;i++){put(e,"EXTMEM",0x7150+i,reply[i]);put(e,"EXTMEM",0x347a+i,reply[i]^255);}
        List<Write> actual=new ArrayList<>(),expected=new ArrayList<>();
        int reads=0;
        for(int i=0;i<(hang?250:1200)&&!done(e);i++){
            int pc=(int)e.getExecutionAddress().getOffset();
            int op=currentProgram.getMemory().getByte(a("CODE",pc))&255;
            int dp=reg(e,"JM_DPSEL")==0?reg(e,"DPTR"):reg(e,"JM_DPTR1");
            if(op==0xe0&&dp==0x714c){put(e,"EXTMEM",dp,(hang||reads<busy)?1:0);reads++;}
            if(op==0xf0)actual.add(new Write(dp,reg(e,"ACC")));
            step(e);
        }
        expected.add(new Write(0x3478,input));expected.add(new Write(0x3479,3));
        expected.add(new Write(0x7140,input));for(int i=0;i<3;i++)expected.add(new Write(0x7140,0));
        for(int i=0;i<4;i++)expected.add(new Write(0x7141,i));expected.add(new Write(0x714c,1));
        if(!hang)for(int i=0;i<4;i++)expected.add(new Write(0x347a+i,reply[i]));
        check(actual.equals(expected),"SPI ordered write trace mismatch");
        if(hang){check(!done(e)&&reads>0,"permanent busy must not return within harness");}
        else {
            check(done(e)&&reg(e,"SP")==0xa0,"SPI return and SP");
            check(reads==busy+1,"SPI poll count");
            for(int i=0;i<4;i++)check(get(e,"EXTMEM",0x347a+i)==reply[i],"SPI readback");
        }
        spiCases++;
    }
    public void run()throws Exception{
        check(Set.of("8051:BE:16:JMS56x-W2-SP-experimental","8051:BE:16:JMS56x-W2-alu-experimental").contains(currentProgram.getLanguageID().toString()),"wrong profile");
        byte[] code=new byte[0xdf65];check(currentProgram.getMemory().getBytes(a("CODE",0),code)==code.length,"CODE read");
        check(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(code)).equals("2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54"),"baseline CODE mismatch");
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        try{
            for(int entry:new int[]{0xab00,0xab1c})for(int n:new int[]{0,1,2,17,255})for(int ea:new int[]{0,1})dptr(e,entry,n,ea);
            println("ORIGINAL_DPTR_PASS cases="+dpCases);
            for(int input:new int[]{0,1,0x5a,0xff})for(int busy:new int[]{0,1,3,7})
                for(int[] reply:new int[][]{{0,0,0,0},{255,255,255,255},{0x12,0x34,0x56,0x78}})spi(e,input,busy,reply,false);
            spi(e,0,0,new int[]{0,0,0,0},true);
        }finally{e.dispose();}
        check(dpCases==20&&spiCases==49,"scenario count");
        println("ORIGINAL_W2_HARDWARE_PROBE_PASS dptr="+dpCases+" spi="+spiCases+" checks="+checks+" steps="+steps);
    }
}
