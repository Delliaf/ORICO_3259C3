// Original W2 IRQ prologue comparison with E4A native evidence.
// Explicitly seed standard IRQ stack; stop before first unmodeled MOVX.
// No device IRQ injection or physical routing claim.
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.*;
import java.util.*;
import java.security.*;
public class OriginalIRQAliasProbe extends GhidraScript {
    int checks=0,steps=0,cases=0,parityMismatches=0;
    Address a(String s,int p){return currentProgram.getAddressFactory().getAddressSpace(s).getAddress(p);}
    void check(boolean b,String why)throws Exception{if(!b)throw new Exception(why);checks++;}
    int reg(EmulatorHelper e,String s){return e.readRegister(s).intValue();}
    void set(EmulatorHelper e,String s,int v){e.writeRegister(s,v);}
    int get(EmulatorHelper e,String s,int p){return e.readMemoryByte(a(s,p))&255;}
    void put(EmulatorHelper e,String s,int p,int v){e.writeMemory(a(s,p),new byte[]{(byte)v});}
    void step(EmulatorHelper e)throws Exception{check(e.step(monitor),"step "+e.getExecutionAddress()+" "+e.getLastError());steps++;}
    public void run()throws Exception{
        String lang=currentProgram.getLanguageID().toString();
        check(Set.of("8051:BE:16:JMS56x-W2-alias-experimental","8051:BE:16:JMS56x-W2-alu-experimental").contains(lang),"wrong profile");
        byte[] code=new byte[0xdf65];
        check(currentProgram.getMemory().getBytes(a("CODE",0),code)==code.length,"CODE read");
        check(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(code)).equals("2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54"),"baseline mismatch");
        int[][] vectors={{3,0x976a,0x9777,0x977a,0x000e,1},{0x13,0x7391,0x739e,0x73a1,0x7000,1},{0x3b,0x6e5d,0x6e6a,0x6e6d,0x5004,1},{0x43,0x8721,0x8729,0x872c,0x7ce0,0}};
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        try{
            for(int[] v:vectors)for(int bank=0;bank<4;bank++)for(int seed:new int[]{0,0x35,0x80,0xff}){
                int psw=0x80|(bank<<3)|(Integer.bitCount(seed)&1);
                set(e,"SP",0x71);set(e,"ACC",seed);set(e,"B",seed^0x73);set(e,"DPTR",((seed^0x34)<<8)|(seed^0x12));set(e,"JM_DPSEL",0);set(e,"PSW",psw);
                for(int i=0;i<32;i++)put(e,"INTMEM",i,i^0x55);
                put(e,"INTMEM",0x70,0x3e);put(e,"INTMEM",0x71,0xcf);
                e.writeRegister(e.getPCRegister(),v[0]);
                step(e);check(e.getExecutionAddress().equals(a("CODE",v[1])),"vector target");
                for(int i=0;i<16&&!e.getExecutionAddress().equals(a("CODE",v[2]));i++)step(e);
                check(e.getExecutionAddress().equals(a("CODE",v[2])),"prologue end");
                int[] expected=v[5]==1?new int[]{0x3e,0xcf,seed,seed^0x73,seed^0x34,seed^0x12,psw}:new int[]{0x3e,0xcf,seed,seed^0x34,seed^0x12,psw};
                check(reg(e,"SP")==0x6f+expected.length,"SP after prologue");
                for(int i=0;i<expected.length;i++)check(get(e,"INTMEM",0x70+i)==expected[i],"saved register byte");
                int expectedPSW=v[5]==1?8|(Integer.bitCount(seed)&1):psw;
                check((reg(e,"PSW")&0xfe)==(expectedPSW&0xfe),"PSW nonparity");
                if(reg(e,"PSW")!=expectedPSW)parityMismatches++;
                for(int i=0;i<32;i++)check(get(e,"INTMEM",i)==(i^0x55),"prologue corrupts register bank");
                for(int i=0;i<16&&!e.getExecutionAddress().equals(a("CODE",v[3]));i++)step(e);
                check(e.getExecutionAddress().equals(a("CODE",v[3])),"first unmodeled access PC");
                check((code[v[3]]&255)==0xe0&&reg(e,"JM_DPSEL")==0&&reg(e,"DPTR")==v[4],"first XDATA read address");
                cases++;
            }
        }finally{e.dispose();}
        check(cases==64,"case count");
        if(lang.contains("-alu-experimental"))check(parityMismatches==0,"corrected parity mismatch");
        println("ORIGINAL_IRQ_ALIAS_PASS cases="+cases+" checks="+checks+" steps="+steps+" parity_mismatches="+parityMismatches);
    }
}
