// W2 original generic read: explicit kinds and selected DPTR; unknown paged read stops.
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.*;
import java.util.*;
import java.io.*;
import java.nio.file.*;
import java.security.*;
public class GenericPointerReplay extends GhidraScript {
    byte[] code; int checks,steps; int[] counts=new int[4];
    void need(boolean yes,String why)throws Exception{if(!yes)throw new Exception(why);checks++;}
    Address a(String s,int p){return currentProgram.getAddressFactory().getAddressSpace(s).getAddress(p);}
    int r(EmulatorHelper e,String s){return e.readRegister(s).intValue();}
    int p(EmulatorHelper e){return (int)e.getExecutionAddress().getOffset();}
    int b(int p){return code[p]&255;}
    int m(EmulatorHelper e,String s,int p){return e.readMemoryByte(a(s,p))&255;}
    void put(EmulatorHelper e,String s,int p,int v){e.writeMemory(a(s,p),new byte[]{(byte)v});}
    void one(EmulatorHelper e,BufferedWriter out,int kind,int bank,int dps,int low,int sp)throws Exception{
        byte[] ram=new byte[256];for(int i=0;i<256;i++)ram[i]=(byte)(i*17+kind+bank);
        ram[bank*8+1]=(byte)low;ram[bank*8+2]=0x40;ram[bank*8+3]=(byte)kind;
        ram[sp+1]=0x65;ram[sp+2]=(byte)0xdf;
        e.writeMemory(a("INTMEM",0),ram);
        e.writeRegister("PSW",bank*8);e.writeRegister("SP",sp+2);e.writeRegister("ACC",0);e.writeRegister("B",0x53);
        e.writeRegister("DPTR",0x1234);e.writeRegister("JM_DPTR1",0x4321);e.writeRegister("JM_DPSEL",dps);put(e,"SFR",0xa8,0x85);
        int addr=dps==0?0x4000+low:0x4321,val=b(addr)^255;
        put(e,"EXTMEM",addr,val);
        int expected=kind==0?ram[low]&255:kind==1?val:b(addr);
        e.writeRegister(e.getPCRegister(),0x59f7);
        int n=0;String event="";
        while(p(e)!=0xdf65&&n<32){
            int pc=p(e),op=b(pc);
            if(kind==0xfe&&op==0xe3){event=String.format("P%04X:%04X",pc,low);break;}
            if(op==0x93)need(((r(e,dps==0?"DPTR":"JM_DPTR1")+r(e,"ACC"))&65535)==addr,"CODE address");
            if(op==0xe0)need(r(e,dps==0?"DPTR":"JM_DPTR1")==addr,"XDATA address");
            need(e.step(monitor),"step "+Integer.toHexString(pc)+" "+e.getLastError());n++;
            if(op==0x93)event=String.format("C%04X:%04X:%02X",pc,addr,r(e,"ACC"));
            if(op==0xe0)event=String.format("X%04X:%04X:%02X",pc,addr,r(e,"ACC"));
            if(op==0xe7)event=String.format("I%04X:%04X:%02X",pc,low,r(e,"ACC"));
        }
        if(kind==0xfe){need(p(e)==0x5a07,"paged boundary");counts[2]++;}
        else{need(p(e)==0xdf65&&r(e,"SP")==sp&&r(e,"ACC")==expected,"return kind="+kind+" bank="+bank+" low="+low);counts[kind==0?0:kind==1?1:3]++;}
        need(m(e,"SFR",0xa8)==0x85&&r(e,"JM_DPSEL")==dps&&(r(e,"PSW")&0x18)==bank*8,"frame");
        int dp=r(e,"DPTR"),dp1=r(e,"JM_DPTR1");
        for(int i=0;i<256;i++){int v=m(e,"INTMEM",i);need(v==(ram[i]&255),"IRAM mutation");}
        out.write(String.format("%d|%d|%d|%d|%d|%04X|%d|%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X|%s|%s\n",kind,bank,dps,low,sp,p(e),n,r(e,"ACC"),r(e,"B"),r(e,"PSW"),r(e,"SP"),dp&255,dp>>8,dp1&255,dp1>>8,r(e,"JM_DPSEL"),m(e,"SFR",0xa8),HexFormat.of().withUpperCase().formatHex(ram),event));
        steps+=n;
    }
    public void run()throws Exception{
        need(currentProgram.getLanguageID().toString().equals("8051:BE:16:JMS56x-W2-alu-experimental"),"profile");
        code=new byte[0xdf65];need(currentProgram.getMemory().getBytes(a("CODE",0),code)==code.length,"CODE read");
        need(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(code)).equals("2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54"),"baseline");
        String[] args=getScriptArgs();need(args.length==1,"output path");
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        try(BufferedWriter out=Files.newBufferedWriter(Path.of(args[0]),StandardOpenOption.CREATE_NEW)){
            for(int k=0;k<256;k++)for(int bank=0;bank<4;bank++)for(int d=0;d<2;d++)one(e,out,k,bank,d,(k*17+bank*37+d*61)&255,(k&1)!=0?0x5f:0xaf);
            for(int k:new int[]{0,1,0xfe,0xff})for(int bank=0;bank<4;bank++)for(int d=0;d<2;d++)for(int low:new int[]{0,0x7f,0x80,0xe0,0xff})one(e,out,k,bank,d,low,0x5f);
        }finally{e.dispose();}
        println("GENERIC_GHIDRA_PASS counts="+Arrays.toString(counts)+" steps="+steps+" checks="+checks);
    }
}
