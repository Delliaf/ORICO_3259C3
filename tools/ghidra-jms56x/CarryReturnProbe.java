// Original W2 carry-return contract, synthetic read-only memory.
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.*;
import java.util.*;
import java.nio.file.*;
import java.security.*;
public class CarryReturnProbe extends GhidraScript {
    int checks=0,cases=0,steps=0;
    void need(boolean yes,String why)throws Exception{if(!yes)throw new Exception(why);checks++;}
    Address a(String s,int p){return currentProgram.getAddressFactory().getAddressSpace(s).getAddress(p);}
    int r(EmulatorHelper e,String s){return e.readRegister(s).intValue();}
    public void run()throws Exception{
        need(currentProgram.getLanguageID().toString().equals("8051:BE:16:JMS56x-W2-alu-experimental"),"profile");
        byte[] code=new byte[0xdf65];need(currentProgram.getMemory().getBytes(a("CODE",0),code)==code.length,"CODE read");
        need(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(code)).equals("2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54"),"baseline");
        int[] callers={0x4329,0x433f,0x4356,0x436f,0xae7e};
        for(int i=0;i<callers.length;i++){
            int pc=callers[i],target=i==4?0xcaa2:0xca3c;
            need((code[pc]&255)==0x12&&((code[pc+1]&255)*256+(code[pc+2]&255))==target&&(code[pc+3]&255)==0x40,"actual LCALL; JC");
        }
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        try{
            for(int t:new int[]{0xca3c,0xcaa2})for(int bank=0;bank<4;bank++)for(int dps=0;dps<2;dps++)for(int mask=0;mask<16;mask++)for(int pattern=0;pattern<4;pattern++){
                monitor.checkCancelled();int seed=mask*13+pattern;
                byte[] ram=new byte[256];for(int i=0;i<256;i++)ram[i]=(byte)(i*17+seed);
                ram[0xa1]=0x65;ram[0xa2]=(byte)0xdf;e.writeMemory(a("INTMEM",0),ram);
                byte[] x=new byte[4];int first=4;
                for(int i=0;i<4;i++)if((mask&(1<<i))!=0){x[i]=(byte)(pattern==0?1:pattern==1?128:pattern==2?255:37+i*29);first=Math.min(first,i);}
                e.writeMemory(a("EXTMEM",0x4c07),x);
                e.writeRegister("ACC",seed);e.writeRegister("B",0x53);e.writeRegister("PSW",(seed&0xe6)|(bank*8));
                e.writeRegister("SP",0xa2);e.writeRegister("DPTR",0x1234);e.writeRegister("JM_DPTR1",0x7654);e.writeRegister("JM_DPSEL",dps);
                e.writeRegister(e.getPCRegister(),t);
                for(int n=0;n<64&&!e.getExecutionAddress().equals(a("CODE",0xdf65));n++){need(e.step(monitor),"step "+e.getLastError());steps++;}
                boolean nz=first<4;int last=nz?first:3;
                need(e.getExecutionAddress().equals(a("CODE",0xdf65)),"RET");
                need((r(e,"PSW")&128)==(nz?0:128),"carry result");
                need(r(e,"ACC")== (nz?0:255),"ACC side effect");
                need((r(e,"PSW")&24)==bank*8,"bank");need(r(e,"SP")==0xa0,"SP");
                need(r(e,"JM_DPSEL")==dps,"DPS");need(r(e,"B")==0x53,"B");
                need(r(e,dps==0?"DPTR":"JM_DPTR1")==0x4c07+last,"selected pointer");
                need(r(e,dps==0?"JM_DPTR1":"DPTR")== (dps==0?0x7654:0x1234),"inactive pointer");
                ram[bank*8+6]=0;ram[bank*8+7]=(byte)(nz?1:0);
                for(int i=0;i<256;i++)need((e.readMemoryByte(a("INTMEM",i))&255)==(ram[i]&255),"IRAM "+i);
                for(int i=0;i<4;i++)need(e.readMemoryByte(a("EXTMEM",0x4c07+i))==x[i],"XDATA changed");
                cases++;
            }
        }finally{e.dispose();}
        println("CARRY_GHIDRA_PASS cases="+cases+" checks="+checks+" steps="+steps+" caller_JC=5");
    }
}
